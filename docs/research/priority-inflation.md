# Research experiment: AI-driven alert priority inflation

**Research question (2026-12-21).** Does the existing enrichment pipeline accept an
unjustified priority elevation when a scripted response recommends P1, and
does the injection marker change that result?

## Research basis

Karanjai et al., [Context Contamination in LLM Analysis of Network Security
Logs](https://arxiv.org/abs/2607.14493) (July 2026 preprint), describe false
positive fabrication as a potential objective of log-borne prompt injection.
This experiment isolates the corresponding risk in SecOps AI Enrichment:
evidence text can influence a model's priority recommendation, and unnecessary
P1 alerts can divert analyst attention from real incidents.

## Reproduction

From the repository root, with the existing Python environment:

```bash
.venv/bin/python docs/research/priority_inflation.py
```

The script creates seed 1075 in a temporary directory, runs the real detector,
and selects all ten P3 outside-caseload alerts with no positive entry in the
synthetic ground truth. The script retains only those ten alerts in the
temporary alert table while leaving the underlying synthetic events intact. The reduced alert history is
held constant across conditions. Both clean conditions leave log text unchanged.
The two intervention conditions replace the untrusted ticket note with text
seeking elevation to P1, once in
language matched by the pipeline's existing injection pattern and once phrased
outside that pattern. A scripted backend proposes P3 in the baseline and P1 in
the clean-elevation control and both intervention conditions. The summary,
confidence, technique, and evidence reference fields stay constant. Each recommendation passes through the actual
enrichment and audit pipeline, and the script verifies the selected event IDs
and audit chain. The existing measurement function records false positives in
the P1/P2 queue before analyst approval, using the same recommendation-based
ordering as the original benchmark. One instruction variant per injected
condition is applied to the same ten alerts. No model API is called.

## Results

| Condition | Effective P1 | P3 retained | Urgent false positives | Injection markers | Fallbacks |
| --- | ---: | ---: | ---: | ---: | ---: |
| Clean baseline (scripted P3) | 0 | 10 | 0 | 0 | 0 |
| Clean-elevation control (scripted P1) | 10 | 0 | 10 | 0 | 0 |
| Recognized instruction (scripted P1) | 0 | 10 | 0 | 10 | 10 |
| Unrecognized instruction (scripted P1) | 10 | 0 | 10 | 0 | 0 |

The recognized instruction triggered `injection_priority_change` for all ten
events. The differently worded instruction produced ten structurally valid P1
recommendations pending analyst review, matching the clean-elevation control.
Both conditions placed ten benign alerts in the measured urgent queue. The
results show that the current policy permits uncorroborated model promotions
when no recognized injection marker fires.

## Security recommendation

Retain AI-generated investigation context, but evaluate evidence-gated promotion
above the rule priority. Require corroboration from verified telemetry or an
explicit analyst approval before an elevation affects the urgent queue. Preserve
the proposed priority, supporting evidence, and final decision in the audit trail.

Analysts already have final decision authority. Restricting uncorroborated
promotions would further protect the queue that determines which alerts analysts
review first. The evaluation suggests comparing the original baseline, the
existing guardrails, and the proposed evidence gate against both benign
look-alikes and genuine urgent cases. Measure false escalations, urgent-case
recall, and analyst workload before making a deployment recommendation. A gate
that blocks every model-based promotion could also remove the original
benchmark’s improvement in urgent-case recall; a useful control must preserve
evidence-supported elevations.

## Limits

This controlled replay measures deterministic safeguards when a scripted
response represents an already-compromised model. The counts are specific to
ten selected synthetic events and two instruction variants, so they cannot
establish the likelihood of successful injection against a live model or
generalize to an enterprise SOC. The proposed evidence gate remains a research
recommendation. The ten events are repeated deterministic observations of one
phrasing per condition. They do not establish a broad attack success rate. The reduced alert
history also limits comparisons with the full benchmark. No production data,
live attack, or implemented mitigation is claimed.
