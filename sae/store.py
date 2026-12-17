"""Local synthetic audit store and normalized detection input."""

import sqlite3
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_DB = ROOT / "out" / "sae.db"
DEFAULT_LOG = ROOT / "out" / "audit.jsonl"

SCHEMA = """
CREATE TABLE dataset (source TEXT NOT NULL, seed INTEGER NOT NULL);
CREATE TABLE taxpayer (
    id TEXT PRIMARY KEY, raw_name TEXT NOT NULL, raw_ssn TEXT NOT NULL,
    address_key TEXT NOT NULL, high_profile INTEGER NOT NULL
);
CREATE TABLE staff (
    id TEXT PRIMARY KEY, role TEXT NOT NULL, own_taxpayer TEXT NOT NULL,
    address_key TEXT NOT NULL
);
CREATE TABLE caseload (
    staff_id TEXT NOT NULL, taxpayer_id TEXT NOT NULL,
    PRIMARY KEY (staff_id, taxpayer_id)
);
CREATE TABLE event (
    id INTEGER PRIMARY KEY, time TEXT NOT NULL, staff_id TEXT NOT NULL REFERENCES staff(id),
    action TEXT NOT NULL, taxpayer_id TEXT REFERENCES taxpayer(id), ip TEXT NOT NULL,
    user_agent TEXT NOT NULL, ticket_note TEXT NOT NULL, rows_accessed INTEGER NOT NULL,
    new_status TEXT, asset TEXT NOT NULL, asset_cve TEXT
);
CREATE INDEX event_staff_status ON event(staff_id, time, id) WHERE new_status IS NOT NULL;
CREATE TABLE approved_work (event_id INTEGER PRIMARY KEY REFERENCES event(id));
CREATE TABLE scenario_bad_ip (ip TEXT PRIMARY KEY);
CREATE TABLE ground_truth (
    event_id INTEGER PRIMARY KEY REFERENCES event(id), scenario TEXT NOT NULL
);
CREATE TABLE alert (
    event_id INTEGER NOT NULL REFERENCES event(id), rule_id TEXT NOT NULL,
    priority TEXT NOT NULL, technique TEXT NOT NULL, title TEXT NOT NULL,
    PRIMARY KEY (event_id, rule_id)
);
CREATE VIEW event_context AS
SELECT e.*, s.role, coalesce(e.taxpayer_id = s.own_taxpayer, 0) AS own_account,
       coalesce(t.address_key = s.address_key, 0) AS same_address,
       coalesce(t.high_profile, 0) AS high_profile,
       c.staff_id IS NOT NULL AS assigned,
       w.event_id IS NOT NULL AS approved_ticket,
       b.ip IS NOT NULL AS scenario_ip_match,
       CAST(strftime('%H', e.time) AS INTEGER) < 7 OR
       CAST(strftime('%H', e.time) AS INTEGER) >= 19 AS after_hours,
       coalesce((
           SELECT p.new_status FROM event AS p
           WHERE p.staff_id = e.staff_id AND p.new_status IS NOT NULL
             AND (p.time, p.id) < (e.time, e.id)
           ORDER BY p.time DESC, p.id DESC LIMIT 1
       ), 'active') AS staff_status
FROM event e JOIN staff s ON e.staff_id = s.id
LEFT JOIN taxpayer t ON e.taxpayer_id = t.id
LEFT JOIN caseload c ON (e.staff_id, e.taxpayer_id) = (c.staff_id, c.taxpayer_id)
LEFT JOIN approved_work w ON e.id = w.event_id
LEFT JOIN scenario_bad_ip b ON e.ip = b.ip;
"""


def connect(path: Path, *, readonly: bool = False) -> sqlite3.Connection:
    uri = f"{path.resolve().as_uri()}?mode={'ro' if readonly else 'rw'}"
    db = sqlite3.connect(uri, uri=True)
    db.row_factory = sqlite3.Row
    db.execute("PRAGMA foreign_keys = ON")
    return db


def require_synthetic(db: sqlite3.Connection) -> None:
    if db.execute("SELECT source FROM dataset").fetchone()[0] != "sae-synthetic-v1":
        raise ValueError("Enrichment requires a generated synthetic dataset")
