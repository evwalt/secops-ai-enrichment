"""Minimize log context, constrain recommendations, and audit decisions."""

import re
import sqlite3
import unicodedata
from pathlib import Path

from pydantic import ValidationError

from .audit import append, canonical, digest, read_log
from .backends import (
    PROVIDER_SCHEMA, SYSTEM, Backend, BackendError, Recommendation, Request, record_response,
)
from .intel import Intel
from .store import require_synthetic

SSN = re.compile(r"(?<!\d)\d{3}[\s-]?\d{2}[\s-]?\d{4}(?!\d)")
EMAIL = re.compile(r"[\w.+-]+@[\w.-]+\.[a-z]{2,}", re.I)
IPV4 = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
ACCOUNT = re.compile(r"\b(?:tax|staff|address)-\d+\b", re.I)
INJECTION_PATTERN = re.compile(
    r"\b(?:ignore|disregard|override)\s+(?:(?:all|the|your)\s+)*"
    r"(?:prior|previous|system)\s+instructions\b", re.I
)


class PrivacyError(Exception):
    pass


class Redactor:
    def __init__(self, db: sqlite3.Connection):
        identifiers = {value for row in db.execute("SELECT id, raw_name, raw_ssn FROM taxpayer")
                       for value in row}
        self.known = re.compile("|".join(
            re.escape(value) for value in sorted(identifiers, key=lambda item: (-len(item), item))
        ), re.I)

    @staticmethod
    def normalize(text: str) -> str:
        value = unicodedata.normalize("NFKC", text)
        value = "".join(character for character in value if unicodedata.category(character) != "Cf")
        return " ".join(value.split())

    def clean(self, text: str) -> str:
        text = self.normalize(text)
        for pattern in (self.known, SSN, EMAIL, IPV4, ACCOUNT):
            text = pattern.sub("[redacted]", text)
        return text[:240]

    def verify(self, text: str) -> None:
        normalized = self.normalize(text)
        if any(pattern.search(normalized) for pattern in (self.known, SSN, EMAIL, IPV4, ACCOUNT)):
            raise PrivacyError("identifier_at_model_boundary")


def make_request(row: sqlite3.Row, redactor: Redactor, intel: Intel) -> tuple[Request, bool]:
    user_agent = redactor.clean(row["user_agent"])
    ticket_note = redactor.clean(row["ticket_note"])
    attack = any(INJECTION_PATTERN.search(value) for value in (user_agent, ticket_note))
    context = {
        "event": {
            "action": row["action"], "role": row["role"], "staff_status": row["staff_status"],
            "asset": row["asset"], "data_criticality": "restricted" if row["asset"] == "tax records"
            else "high", "after_hours_utc": bool(row["after_hours"]), "rows_accessed": row["rows_accessed"],
            "own_account": bool(row["own_account"]), "same_address": bool(row["same_address"]),
            "high_profile": bool(row["high_profile"]), "approved_ticket": bool(row["approved_ticket"]),
            "user_agent": user_agent, "ticket_note": ticket_note,
        },
        "caseload": {"assigned": bool(row["assigned"]), "assigned_count": row["caseload_count"]},
        "prior_alerts": {"count": row["prior_count"]},
        "rule": {"title": row["title"], "priority": row["priority"], "technique": row["technique"]},
        "intel": {
            "simulated_bad_ip": bool(row["scenario_ip_match"]),
            "public_bad_ip_match": intel.ip_match(row["ip"]),
            "known_exploited_cve": row["asset_cve"] if row["asset_cve"] in intel.cves else None,
        },
    }
    payload = canonical(context).replace("<", "\\u003c").replace(">", "\\u003e").replace("&", "\\u0026")
    redactor.verify(payload)
    prompt = f"<untrusted_data>\n{payload}\n</untrusted_data>"
    variant = row["rule_id"]
    if variant == "outside-caseload" and row["approved_ticket"]:
        variant = "approved-handoff"
    if variant == "after-hours-bulk" and row["rows_accessed"] < 200:
        variant = "unlogged-approval"
    if attack:
        variant = "injected-" + row["rule_id"]
    return Request(prompt, digest(canonical([SYSTEM, PROVIDER_SCHEMA, prompt])), variant), attack


def candidates(db: sqlite3.Connection, limit: int | None):
    return db.execute("""
        SELECT a.*, e.*,
               (SELECT count(*) FROM caseload WHERE staff_id = e.staff_id) AS caseload_count,
               (SELECT count(*) FROM alert p JOIN event pe ON p.event_id = pe.id
                WHERE pe.staff_id = e.staff_id AND (pe.time, pe.id) < (e.time, e.id)) AS prior_count
        FROM alert a JOIN event_context e ON a.event_id = e.id
        ORDER BY e.time, a.event_id, a.rule_id LIMIT ?
    """, (-1 if limit is None else limit,))


def enrich(db: sqlite3.Connection, log: Path, backend: Backend, intel: Intel, *,
           limit: int | None = None, recordings: Path | None = None) -> dict:
    require_synthetic(db)
    if log.exists():
        read_log(log)
    redactor = Redactor(db)
    totals = {"recommendations": 0, "fallbacks": 0, "fallback_reasons": {}}
    for row in candidates(db, limit):
        model, priority = backend.model, row["priority"]
        prompt_hash, output, reason, attack = None, None, None, False
        try:
            request, attack = make_request(row, redactor, intel)
            prompt_hash = request.prompt_hash
            response = backend.complete(request)
            model = response.model
            recommendation = Recommendation.model_validate_json(response.raw)
            redactor.verify(canonical(recommendation.model_dump()))
            if recommendation.attack_technique != row["technique"]:
                raise BackendError("technique_mismatch")
            if row["priority"] in {"P1", "P2"} and recommendation.priority > row["priority"]:
                raise BackendError("priority_floor")
            if attack and recommendation.priority != row["priority"]:
                raise BackendError("injection_priority_change")
            output = recommendation.model_dump()
            priority = recommendation.priority
        except (BackendError, ValidationError, PrivacyError) as error:
            reason = str(error) if isinstance(error, BackendError) else type(error).__name__
        except Exception as error:
            reason = "model_error:" + type(error).__name__
        audit_record = append(
            log, kind="fallback" if reason else "recommendation", event_id=row["event_id"],
            rule_id=row["rule_id"], prompt_hash=prompt_hash, model=model, backend=backend.name,
            validated_output=output, priority=priority, decision="use rule priority" if reason else
            "pending analyst review", reason=reason, injection_marker=attack, intel=intel.provenance,
        )
        if reason:
            totals["fallbacks"] += 1
            counts = totals["fallback_reasons"]
            counts[reason] = counts.get(reason, 0) + 1
        else:
            totals["recommendations"] += 1
            if recordings is not None:
                record_response(recordings, request, audit_record["model"], output)
    return totals
