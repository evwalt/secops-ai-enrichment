#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
python=.venv/bin/python
run="$(mkdir -p out && mktemp -d out/live.XXXXXX)"
printf 'Live run files: %s\n' "$run"
"$python" -m sae generate --db "$run/sae.db"
"$python" -m sae detect --db "$run/sae.db"
live_status=0
"$python" -m sae enrich --db "$run/sae.db" --log "$run/audit.jsonl" --backend cli \
  --limit "${1:-25}" --record || live_status=$?
"$python" -m sae verify-log --log "$run/audit.jsonl"
"$python" scripts/measure.py --db "$run/sae.db" --log "$run/audit.jsonl" --output "$run/results"
exit "$live_status"
