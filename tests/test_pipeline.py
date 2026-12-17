import json
from contextlib import closing

import pytest

from sae.audit import append, read_log
from sae.backends import ReplayBackend, Response
from sae.detect import detect, load_rules
from sae.enrich import enrich
from sae.generate import generate
from sae.intel import load_intel
from sae.measure import measure
from sae.review import review
from sae.store import ROOT, connect


def test_dataset_and_detection(audit_db, tmp_path):
    second_path = tmp_path / "second.db"
    generate(second_path, 1075)
    with closing(connect(second_path)) as second:
        detect(second)
        assert list(audit_db.iterdump()) == list(second.iterdump())
    assert 19_000 <= audit_db.execute("SELECT count(*) FROM event").fetchone()[0] <= 21_000
    assert audit_db.execute("SELECT count(*) FROM staff").fetchone()[0] == 150
    assert audit_db.execute("SELECT count(DISTINCT substr(time, 1, 10)) FROM event").fetchone()[0] == 30
    assert {rule.id for rule in load_rules()} == {path.stem for path in (ROOT / "kql").glob("*.kql")}
    before = audit_db.execute("SELECT count(*) FROM alert").fetchone()[0]
    assert detect(audit_db) == before
    with pytest.raises(ValueError, match="already exists"):
        generate(second_path, 1075)


def test_pipeline_and_reviews(audit_db, tmp_path, benchmark_fixture):
    log = tmp_path / "audit.jsonl"
    backend = ReplayBackend(tmp_path, benchmark_fixture)
    totals = enrich(audit_db, log, backend, load_intel())
    assert totals["recommendations"] > 0
    assert totals["fallbacks"] == 6
    first = read_log(log)[0]
    count = review(audit_db, log, demo=False, event=first["event_id"], rule=first["rule_id"],
                   decision="override", priority="P4", analyst="test analyst")
    assert count == 1
    assert read_log(log)[-1]["recommendation_hash"] == first["hash"]
    assert read_log(log)[-1]["priority"] == "P4"
    assert review(audit_db, log, demo=True, event=None, rule=None, decision=None,
                  priority=None, analyst=None) > 0
    assert review(audit_db, log, demo=True, event=None, rule=None, decision=None,
                  priority=None, analyst=None) == 0
    report = measure(audit_db, log, tmp_path)
    assert report["rules"]["false_positives"] > 0
    assert report["rules"]["false_negatives"] == 5
    assert report["injection_priorities_unchanged"] == report["injection_markers"] == 6
    assert report["enriched_top_priority"]["precision"] > report["rules_top_priority"]["precision"]
    assert report["enriched_top_priority"]["recall"] > report["rules_top_priority"]["recall"]
    assert json.loads((tmp_path / "results.json").read_text()) == report


def test_audit_tamper_and_checkpoint(tmp_path):
    log = tmp_path / "audit.jsonl"
    append(log, kind="recommendation", priority="P2")
    checkpoint = append(log, kind="analyst", decision="approve")["hash"]
    assert len(read_log(log, head=checkpoint)) == 2
    lines = log.read_text().splitlines(keepends=True)
    log.write_text(lines[0].replace('"P2"', '"P4"') + lines[1])
    with pytest.raises(ValueError, match="Invalid audit digest"):
        read_log(log)
    with pytest.raises(ValueError, match="Invalid audit digest"):
        append(log, kind="replacement")
    log.write_text(lines[0])
    with pytest.raises(ValueError, match="trusted checkpoint"):
        read_log(log, head=checkpoint)


def test_exact_recording_replay(audit_db, tmp_path, benchmark_fixture):
    fixture = ReplayBackend(tmp_path, benchmark_fixture)
    directory = tmp_path / "recorded"

    class FakeLive:
        name = "test backend"
        model = "test model"

        def complete(self, request):
            return Response(self.model, fixture.complete(request).raw)

    intel = load_intel()
    live_log = tmp_path / "live.jsonl"
    assert enrich(audit_db, live_log, FakeLive(), intel, limit=1, recordings=directory)["recommendations"] == 1
    replay_log = tmp_path / "replay.jsonl"
    assert enrich(audit_db, replay_log, ReplayBackend(directory), intel, limit=1)["recommendations"] == 1
    original, reproduced = read_log(live_log)[0], read_log(replay_log)[0]
    assert original["prompt_hash"] == reproduced["prompt_hash"]
    assert original["validated_output"] == reproduced["validated_output"]


def test_intel_downgrades_to_snapshot_on_fetch_failure(monkeypatch):
    def unavailable(*args, **kwargs):
        raise OSError("synthetic network failure")

    monkeypatch.setattr("sae.intel.urllib.request.urlopen", unavailable)
    intel = load_intel(refresh=True)
    assert intel.provenance["ip"]["mode"] == intel.provenance["kev"]["mode"] == "snapshot"
    assert intel.provenance["kev"]["error"] == "OSError"
    assert "CVE-2023-4966" in intel.cves
    assert not intel.ip_match("203.0.113.66")
