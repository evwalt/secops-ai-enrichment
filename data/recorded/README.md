# Live response recordings

Run `scripts/run_live.sh` to collect accepted, schema-validated CLI responses.
Each recording contains the model identifier, the validated response, and the
prompt digest. The replay backend selects responses by exact prompt digest.
Use `tests/fixtures/` for hand-written test responses.
