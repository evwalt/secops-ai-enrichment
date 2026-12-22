# AI-assisted triage for unauthorized taxpayer-record access

The State Tax Agency pipeline detects unauthorized access to taxpayer records in enterprise audit logs and turns rule alerts into evidence-linked recommendations for incident responders. A measured replay shows which cases reach the front of the queue and how the system handles compromised model responses.

For nontechnical audiences, read the [leadership briefing](docs/briefing/leadership-brief.md) and the [plain-language analyst guide](docs/briefing/plain-language-summary.md).

For decisions about emerging AI security technology, see the [research watch and decision log](docs/research/technology-watch.md) and [seven-option technology evaluation](docs/research/ai-secops-options.md).

## Overview

The scenario covers the unauthorized access, inspection, or disclosure of tax information (UNAX) described in IRS Publication 1075. The fictional agency generates 30 days of synthetic sign-ins, taxpayer lookups, record views, bulk operations, and privilege changes across 150 staff. Planted cases include own-account access, same-address browsing, and access after separation. The generator includes approved after-hours work, assigned high-profile cases, and other look-alikes that exercise detection precision.

## Architecture

```text
Synthetic audit events and ground truth
  ├─ SQLite events and caseload → Sigma-style rules → alerts
  │                                  └─ KQL twins for Microsoft Sentinel
  └─ ground truth → evaluation and scripted analyst review
Alerts → minimized context + public intel → structured model response
       → validation and priority floor → analyst review
       → hash-chained audit trail → verification and queue metrics
```

The KQL twins expect a normalized `StateTaxAuditContext_CL` event table. Its Boolean columns come from the same joins and UTC window as SQLite's `event_context` view, including caseload membership, approved work, the latest preceding status event, and simulated bad-IP membership. The synthetic generator uses documentation IP ranges. Enrichment annotates public IP matches separately from the synthetic indicator.

## Design decisions

- The model receives caseload and account relationship flags, a count of prior alerts, asset criticality, and an ATT&CK technique. The pipeline strips synthetic names and identifiers from free text and verifies the rendered prompt before transmission. Log text and feed-derived facts go inside escaped `untrusted_data` tags.
- The API and CLI request structured output, and Pydantic checks each response. The model can recommend P1 for a P2 rule, but only an analyst can lower a P2 rule below P2 or a P1 rule below P1. Recognized instruction-override text locks the rule priority. A rejected priority change, invalid response, or provider error falls back to the original rule priority. An approved ticket comes from the work registry.
- The CLI model runs with tools and MCP disabled. Analysts approve or override through `sae review`. The audit chain records prompt hashes, outcomes, and analyst decisions. Save its head independently and pass that value to `verify-log --head` to check for tail truncation.
- Replay uses the exact prompt hash to select a recorded response. The offline benchmark uses explicitly selected hand-written fixtures, including compromised responses. Public intelligence is cached with fetch dates, and refresh failures use the bundled snapshot. [CISA KEV catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) · [FireHOL level 1](https://iplists.firehol.org/?ipset=firehol_level1)

## Getting started

### Prerequisites

Use Python 3.13 and a POSIX shell. The live run uses an authenticated Claude Code CLI. The optional API backend reads `ANTHROPIC_API_KEY` and uses `SAE_MODEL` when set.

### Run

```bash
scripts/dev_up.sh
```

This creates the virtual environment, generates the dataset, runs detection, replays the fixture responses, executes scripted analyst review, checks the audit trail, and produces the measurement and conformance reports in the run directory, leaving the committed live results in `results/` unchanged. The script prints the per-run directory containing the database and audit log.

Run the Claude CLI sample after setup. Accepted responses are recorded by prompt hash under `data/recorded/`. Its audit log and separate measurements stay under the reported run directory.

```bash
scripts/run_live.sh
```

Use `.venv/bin/python -m sae --help` for commands, or add `--help` to a command for its flags. To refresh the public feeds, pass `--refresh-intel` to `enrich`.

### Test

```bash
.venv/bin/python -m pytest -q
```

## Results

On 20,025 synthetic events, the rules detected 70 of 75 planted cases with 76.92% precision and 93.33% recall. In the live run, Claude Sonnet enriched all 91 alerts through the Claude CLI backend, and every response passed schema validation, so none fell back to the rule priority. Enrichment raised recall in the P1/P2 queue from 66.67% to 81.33% (61 of 75 planted cases, up from 50) and precision from 81.97% to 84.72%, without adding a false positive. All six alerts carrying prompt-injection text kept their rule priority. The estimated triage saving was 182 minutes, assuming accepted recommendations reduce triage from five to three minutes per alert.

The offline benchmark replays hand-written fixtures that include compromised model responses. There, three attempted downgrades hit the priority floor and three malformed responses failed schema validation, and each alert fell back to its rule priority. The conformance check scores this pipeline as meeting 8 of 13 controls, with 4 waiting on organizational steps such as privacy assessment approval and 1 unmet requirement for an approved sensitive-data model boundary. The conformance check also evaluates the MCP Guardrail Gateway, an application built before the standard, as a security team would when partnering with an application owner. The check maps each gap to an engineering fix or an organizational step, and the gateway's audit log now carries the same tamper-evident hash chain (AIS-07).

See the [measurement report](results/results.md), [machine-readable results](results/results.json), and [control conformance assessment](results/conformance.md).

## Roadmap

- Add a local model backend with Ollama.
- Run the KQL twins in a Microsoft Sentinel workspace and compare results to SQLite.
- Hand analyst-approved cases to SOAR.

## Repository structure

| Path | Contents |
| --- | --- |
| `sae/` | CLI, SQLite pipeline, model backends, audit trail, and measurement |
| `rules/` and `kql/` | Sigma-style detection rules and Sentinel query twins |
| `data/intel/` and `data/recorded/` | Intelligence snapshots and live response recordings |
| `standard/` and `docs/` | Control catalog and supporting documentation |
| `tests/` | Offline pipeline and adversarial verification |
| `scripts/` and `results/` | Run scripts and generated reports |
