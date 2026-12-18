# AI security control conformance

The synthetic pipeline was built to the standard. The MCP Guardrail Gateway is an existing application built before the standard, assessed to identify gaps and plan remediation as a security team would assess an application it partners on. Pending evidence and pending owner review count as unmet. Gateway paths are relative to the gateway repository. A Met rating covers the demonstrated repository behavior.

| Control | State Tax Agency pipeline | MCP Guardrail Gateway (existing application) |
| --- | --- | --- |
| AIS-01 Minimize and redact taxpayer and personal data before any model call | **Met**. Synthetic identifiers removed at the prompt boundary. `sae/enrich.py`, `tests/red_team/test_injection.py` | **Not met**. Pattern redaction exists. Taxpayer minimization and an FTI-specific policy are absent. `src/security/middleware.py`, `docs/THREAT_MODEL.md` |
| AIS-02 Approved model boundary: FTI only to models inside an approved boundary | **Not met**. Synthetic-only generator and egress guard. No approved FTI model boundary. `sae/store.py`, `sae/backends.py` | **Not met**. Optional Anthropic backend. No approved FTI boundary is documented. `src/agent/agent_runner.py` |
| AIS-03 Treat log fields and retrieved content as untrusted; defend against prompt injection | **Met**. Delimited evidence plus deterministic priority floor. `sae/enrich.py`, `tests/red_team/test_injection.py` | **Met**. Untrusted output fencing backed by independent gateway checks. `src/gateway/secure_gateway.py`, `tests/red_team/test_exploits.py` |
| AIS-04 Schema-constrain and validate model output; deterministic fallback | **Met**. Provider schema, Pydantic validation and rule-priority fallback. `sae/backends.py`, `sae/enrich.py`, `tests/red_team/test_injection.py` | **Not met**. Tool input schemas and authorization checks exist. No validated recommendation schema with deterministic priority fallback. `src/agent/agent_runner.py`, `src/gateway/secure_gateway.py` |
| AIS-05 AI recommends, a person decides consequential actions | **Met**. Human-operated CLI records a decision. Model has no action interface. `sae/review.py`, `sae/backends.py` | **Not met**. Scoped gateway tool decisions occur automatically. No human approval workflow is documented. `src/gateway/secure_gateway.py`, `src/agent/agent_runner.py` |
| AIS-06 Least-privilege access for AI components and agents | **Met**. Model has no tools. Enrichment opens the synthetic database read-only. `sae/__main__.py`, `sae/backends.py` | **Met**. Verified session identity and deny-by-default tool scopes. `src/security/middleware.py`, `src/gateway/secure_gateway.py` |
| AIS-07 Tamper-evident audit log of every AI recommendation and human decision | **Met**. Hash chain covers recommendation, fallback, and review. Independent head supports truncation checks. `sae/audit.py`, `tests/test_pipeline.py` | **Met**. Hash-chained allow, block, and error decisions with a verify command and truncation check against a trusted head. The gateway has no human decision step (see AIS-05). `src/security/audit.py`, `scripts/verify_audit.py`, `tests/test_audit_log.py` |
| AIS-08 Measure detection fidelity before use and on a schedule | **Met**. Truth-labeled evaluation and scheduled replay in CI. `results/results.md`, `.github/workflows/ci.yml` | **Not met**. Service-level and decision correctness evaluation exists. No scheduled detection-fidelity measure was found. `docs/SLO.md`, `.github/workflows/security-ci.yml` |
| AIS-09 Risk assessment before deployment | **Pending**. Risk assessment drafted. Required privacy assessments and approval remain open. `docs/risk-assessment/genai-risk-assessment.md` | **Not met**. STRIDE threat model and residual risks documented. No deployment risk acceptance evidence. `docs/THREAT_MODEL.md` |
| AIS-10 Adversarial and red-team testing | **Met**. Injection, privacy, and malformed-output exercises. `tests/red_team/test_injection.py` | **Met**. Offline red-team exercises include compromised model behavior. `tests/red_team/test_exploits.py`, `README.md` |
| AIS-11 Vet models, vendors, and AI supply chain | **Pending**. Options and threats documented. A selected deployment and supplier acceptance remain open. `docs/research/ai-secops-options.md`, `docs/research/ai-threats-to-security-tooling.md` | **Not met**. Dependency audit in CI. No documented model or vendor review. `.github/workflows/security-ci.yml`, `pyproject.toml` |
| AIS-12 Incident response for AI failure or misuse | **Pending**. Standard specifies the response requirements. An operational playbook and tabletop record remain open. `docs/standard/ai-security-standard.md` | **Not met**. Error-budget policy exists. No AI incident-response playbook was found. `docs/SLO.md` |
| AIS-13 Training and documentation for staff who use AI outputs | **Pending**. Staff briefing found. Training completion remains open. `docs/briefing/plain-language-summary.md` | **Not met**. Technical documentation exists. No staff training evidence was found. `README.md`, `GLOSSARY.md` |

## Gateway remediation plan

| Control | Gap type | Plan |
| --- | --- | --- |
| AIS-01 | Engineering fix | Extend redaction, which already covers dashed SSNs, to other taxpayer identifiers such as ITINs and account numbers, and apply a data-classification policy before tool output reaches the model. |
| AIS-02 | Engineering fix | Allowlist approved model endpoints in configuration and refuse the cloud backend when session data is classified as federal tax information. |
| AIS-04 | Not applicable to an agent gateway | The gateway emits no recommendations. Tool arguments are already checked against input schemas and authorization. |
| AIS-05 | Engineering fix | Route high-impact tools (write or delete) to a person for approval before execution and record the decision in the audit chain. |
| AIS-08 | Engineering fix | Run the red-team decision-correctness suite on a schedule in CI as the gateway's equivalent of a fidelity measure. |
| AIS-09 | Organizational step | Obtain system-owner risk acceptance on the SIMM 5305-F form, starting from `docs/THREAT_MODEL.md`. |
| AIS-11 | Organizational step | Document model and vendor review beyond the CI dependency audit. |
| AIS-12 | Organizational step | Create an AI incident-response playbook that uses the verified audit chain for forensics. |
| AIS-13 | Organizational step | Train operators who configure scopes and read the audit log. |

- State Tax Agency pipeline: 8/13 met, 4 pending organizational steps.
- MCP Guardrail Gateway (existing application): 4/13 met, with 4 engineering fixes, 4 organizational steps, and 1 not applicable.
