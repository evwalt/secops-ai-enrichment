"""Append and verify a hash-chained JSONL audit trail."""

import fcntl
import hashlib
import json
import os
from datetime import UTC, datetime
from pathlib import Path

GENESIS = "0" * 64


def canonical(value) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def digest(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()


def read_entries(stream, *, head: str | None = None) -> list[dict]:
    rows = []
    previous = GENESIS
    for index, line in enumerate(stream, 1):
        try:
            row = json.loads(line)
            claimed = row.pop("hash")
        except (TypeError, KeyError, AttributeError, json.JSONDecodeError) as error:
            raise ValueError(f"Malformed audit record at line {index}") from error
        if not line.endswith("\n") or row.get("previous_hash") != previous:
            raise ValueError(f"Broken audit chain at line {index}")
        if claimed != digest(canonical(row)):
            raise ValueError(f"Invalid audit digest at line {index}")
        rows.append({**row, "hash": claimed})
        previous = claimed
    if head is not None and previous != head:
        raise ValueError("Audit head differs from the trusted checkpoint")
    return rows


def read_log(path: Path, *, head: str | None = None) -> list[dict]:
    with path.open() as stream:
        fcntl.flock(stream, fcntl.LOCK_SH)
        return read_entries(stream, head=head)


def append(path: Path, **record) -> dict:
    path.parent.mkdir(parents=True, exist_ok=True)
    with os.fdopen(os.open(path, os.O_RDWR | os.O_CREAT | os.O_APPEND, 0o600), "a+") as stream:
        fcntl.flock(stream, fcntl.LOCK_EX)
        stream.seek(0)
        rows = read_entries(stream)
        stored = {
            **record,
            "timestamp": datetime.now(UTC).isoformat(),
            "previous_hash": rows[-1]["hash"] if rows else GENESIS,
        }
        stored["hash"] = digest(canonical(stored))
        stream.write(canonical(stored) + "\n")
        stream.flush()
        os.fsync(stream.fileno())
        return stored
