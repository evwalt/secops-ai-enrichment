"""Record analyst approvals and overrides without taking incident actions."""

import sqlite3
from pathlib import Path

from .audit import append, read_log


def recommendations(entries: list[dict]) -> dict[tuple[int, str], dict]:
    return {(record["event_id"], record["rule_id"]): record for record in entries
            if record["kind"] in {"recommendation", "fallback"}}


def review(db: sqlite3.Connection, log: Path, *, demo: bool, event: int | None, rule: str | None,
           decision: str | None, priority: str | None, analyst: str | None) -> int:
    entries = read_log(log)
    latest = recommendations(entries)
    if demo:
        cases = {row[0] for row in db.execute("SELECT event_id FROM ground_truth")}
        reviewed = {row["recommendation_hash"] for row in entries if row["kind"] == "analyst"}
        targets = [item for item in latest.values() if item["hash"] not in reviewed]
    else:
        if (event, rule) not in latest:
            raise ValueError("No recommendation or fallback exists for this event and rule")
        targets = [latest[event, rule]]
        cases = set()
    for item in targets:
        actor = analyst
        selected, disposition = priority or item["priority"], decision
        if demo:
            actor = "scripted analyst (ground truth)"
            selected = "P4" if item["event_id"] not in cases else min(item["priority"], "P2")
            disposition = "approve" if selected == item["priority"] else "override"
        append(log, kind="analyst", event_id=item["event_id"], rule_id=item["rule_id"],
               prompt_hash=item["prompt_hash"], model=item["model"], priority=selected,
               validated_output=item["validated_output"], decision=disposition, analyst=actor,
               recommendation_hash=item["hash"])
    return len(targets)
