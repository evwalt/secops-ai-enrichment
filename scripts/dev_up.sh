#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
python3.13 -m venv .venv
.venv/bin/python -m pip --disable-pip-version-check --no-cache-dir install -r requirements.txt

run="$(mkdir -p out && mktemp -d out/offline.XXXXXX)"
python=.venv/bin/python
"$python" -m sae generate --db "$run/sae.db"
"$python" -m sae detect --db "$run/sae.db"
"$python" -m sae enrich --db "$run/sae.db" --log "$run/audit.jsonl" --backend replay --fixtures tests/fixtures/benchmark.json
"$python" -m sae review --db "$run/sae.db" --log "$run/audit.jsonl" --demo
"$python" -m sae verify-log --log "$run/audit.jsonl"
"$python" scripts/measure.py --db "$run/sae.db" --log "$run/audit.jsonl" --output "$run/results"
"$python" -m sae conform
printf 'Run files: %s\n' "$run"
