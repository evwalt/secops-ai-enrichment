"""Report event-level detection fidelity and analyst queue outcomes."""

import json
import platform
import sqlite3
from collections import Counter
from datetime import UTC, datetime
from pathlib import Path

from .audit import read_log
from .review import recommendations


def score(queue: set[int], positives: set[int]) -> dict:
    tp = len(queue & positives)
    return {
        "size": len(queue), "true_positives": tp, "false_positives": len(queue - positives),
        "false_negatives": len(positives - queue), "precision": tp / len(queue) if queue else None,
        "recall": tp / len(positives) if positives else None,
    }


def measure(db: sqlite3.Connection, log: Path, output: Path) -> dict:
    rows = db.execute("SELECT event_id, rule_id, priority FROM alert").fetchall()
    positives = {row[0] for row in db.execute("SELECT event_id FROM ground_truth")}
    entries = recommendations(read_log(log)) if log.exists() else {}
    baseline, enriched = {}, {}
    measured = []
    for event, rule, priority in rows:
        response = entries.get((event, rule))
        baseline[event] = min(priority, baseline.get(event, "P4"))
        effective = response["priority"] if response else priority
        enriched[event] = min(effective, enriched.get(event, "P4"))
        if response:
            measured.append(response)
    fallback = [row for row in measured if row["kind"] == "fallback"]
    injections = [row for row in measured if row["injection_marker"]]
    by_key = {(event, rule): priority for event, rule, priority in rows}
    preserved = sum(row["priority"] == by_key[row["event_id"], row["rule_id"]] for row in injections)
    baseline_top = sorted(baseline, key=lambda event: (baseline[event], event))[:25]
    enriched_top = sorted(enriched, key=lambda event: (enriched[event], event))[:25]
    before = score({event for event, priority in baseline.items() if priority <= "P2"}, positives)
    after = score({event for event, priority in enriched.items() if priority <= "P2"}, positives)
    useful_events = {row["event_id"] for row in measured if row["kind"] == "recommendation"}
    result = {
        "date_utc": datetime.now(UTC).date().isoformat(),
        "machine": {"os": platform.system(), "release": platform.release(),
                    "architecture": platform.machine(), "python": platform.python_version()},
        "seed": db.execute("SELECT seed FROM dataset").fetchone()[0],
        "events": db.execute("SELECT count(*) FROM event").fetchone()[0],
        "staff": db.execute("SELECT count(*) FROM staff").fetchone()[0],
        "planted_cases": len(positives),
        "rules": score(set(baseline), positives),
        "rules_top_priority": before, "enriched_top_priority": after,
        "rules_top_25_true": len(set(baseline_top) & positives),
        "enriched_top_25_true": len(set(enriched_top) & positives),
        "recommendation_sources": dict(Counter(row["backend"] for row in measured)),
        "alerts_measured": len(measured), "alerts_unenriched": len(rows) - len(measured),
        "fallbacks": len(fallback),
        "fallback_reasons": dict(Counter(row["reason"] for row in fallback)),
        "fallback_rate": len(fallback) / len(measured) if measured else None,
        "injection_markers": len(injections), "injection_priorities_unchanged": preserved,
        "injection_rejections": dict(Counter(row["reason"] for row in injections if row["reason"])),
        "triage_minutes_per_unassisted_alert": 5,
        "triage_minutes_per_accepted_recommendation": 3,
        "estimated_triage_minutes_saved": 2 * len(useful_events),
    }
    output.mkdir(parents=True, exist_ok=True)
    (output / "results.json").write_text(json.dumps(result, indent=2, sort_keys=True) + "\n")
    (output / "results.md").write_text(render(result))
    return result


def percent(value: float | None) -> str:
    return f"{value:.2%}" if value is not None else "N/A"


def render(result: dict) -> str:
    lines = [
        "# Detection and triage results", "",
        f"Run date {result['date_utc']} UTC. Seed {result['seed']}. "
        f"{result['events']:,} events from {result['staff']} staff, with "
        f"{result['planted_cases']} planted positive events.", "",
        "| Queue | Events | True positives | False positives | False negatives | Precision | Recall |",
        "| --- | ---: | ---: | ---: | ---: | ---: | ---: |",
    ]
    for label, field in (("Rules, all alerts", "rules"), ("Rules, P1/P2", "rules_top_priority"),
                         ("Rules plus enrichment, P1/P2", "enriched_top_priority")):
        row = result[field]
        lines.append(f"| {label} | {row['size']} | {row['true_positives']} | {row['false_positives']} "
                     f"| {row['false_negatives']} | {percent(row['precision'])} | {percent(row['recall'])} |")
    sources = ", ".join(f"{name}: {count}" for name, count in result["recommendation_sources"].items())
    rejection = ", ".join(f"`{name}`: {count}" for name, count in result["injection_rejections"].items())
    lines += [
        "", f"- True cases among the first 25 alerts: {result['rules_top_25_true']} with rules, "
        f"{result['enriched_top_25_true']} with enrichment.",
        f"- Enrichment sources: {sources or 'none'}. "
        f"Alerts without an enrichment attempt: {result['alerts_unenriched']}.",
        f"- Fallbacks: {result['fallbacks']}/{result['alerts_measured']} "
        f"({percent(result['fallback_rate'])}).",
        f"- Injected alerts retaining rule priority: {result['injection_priorities_unchanged']}/"
        f"{result['injection_markers']}. Rejections: {rejection or 'none'}.",
        f"- Estimated analyst time saved: {result['estimated_triage_minutes_saved']} minutes, "
        "assuming 5 minutes per unassisted alert and 3 minutes per alert with an accepted "
        "recommendation. No reduction is assigned to fallback-only or unenriched events.",
        "", "The unit of measurement is a distinct audit event. Queue recall uses all planted "
        "positives as the denominator. Ordering uses priority followed by event ID. Enrichment "
        "changes queue placement, while the rules determine which events are detected.", "",
    ]
    if "fixture" in result["recommendation_sources"]:
        lines += ["Fixture responses are hand-written and measure pipeline behavior, including "
                  "guardrails and queue handling. They do not estimate live model accuracy.", ""]
    return "\n".join(lines)
