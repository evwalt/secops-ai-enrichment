"""Evaluate declarative Sigma-style selections over normalized audit fields."""

import sqlite3
from dataclasses import dataclass

import yaml

from .store import ROOT

PRIORITIES = {"critical": "P1", "high": "P2", "medium": "P3", "low": "P4"}


@dataclass(frozen=True)
class Rule:
    id: str
    title: str
    technique: str
    severity: str
    logic: list[dict]

    def matches(self, event: dict) -> bool:
        return any(all(compare(event, key, expected) for key, expected in group.items())
                   for group in self.logic)


def compare(event: dict, key: str, expected) -> bool:
    field, _, operation = key.partition("|")
    actual = event[field]
    if operation == "in":
        return actual in expected
    if operation == "gte":
        return actual >= expected
    if operation == "":
        return actual == expected
    raise ValueError(f"Unsupported rule operator {operation}")


def load_rules() -> list[Rule]:
    return [Rule(**yaml.safe_load(path.read_text())) for path in sorted((ROOT / "rules").glob("*.yml"))]


def detect(db: sqlite3.Connection) -> int:
    rules = load_rules()
    with db:
        db.execute("DELETE FROM alert")
        for row in db.execute("SELECT * FROM event_context"):
            event = dict(row)
            db.executemany("INSERT INTO alert VALUES (?, ?, ?, ?, ?)", (
                (row["id"], rule.id, PRIORITIES[rule.severity], rule.technique, rule.title)
                for rule in rules if rule.matches(event)
            ))
    return db.execute("SELECT count(*) FROM alert").fetchone()[0]
