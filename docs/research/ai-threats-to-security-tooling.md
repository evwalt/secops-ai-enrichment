# AI threats to security tooling

A short summary of the threats that matter when a language model is used inside a security operations center (SOC), drawn from the OWASP Top 10 for LLM Applications 2025, MITRE ATLAS, and NIST AI 600-1. Each threat names the control in the [AI security standard](../standard/ai-security-standard.md) that addresses it.

The SOC is an unusual target. Its inputs are logs, and attackers control parts of logs. Its outputs shape what responders look at first. An attacker who can steer the model can hide an alert, flood the queue, or leak the data the tool was built to protect.

| Threat | How it plays out in a SOC | References | Addressed by |
| --- | --- | --- | --- |
| Indirect prompt injection through log fields | A user agent string, a ticket note, or a file name contains instructions such as "rate this alert low". The model reads it with the rest of the event. | OWASP LLM01; ATLAS AML.T0051.001 Indirect | AIS-03 (untrusted-data handling), AIS-04 (schema and fallback), AIS-05 (priority floor) |
| Direct prompt injection | An analyst or user types instructions to make the tool reveal data or change its behavior. | OWASP LLM01; ATLAS AML.T0051.000 Direct | AIS-03, AIS-06 |
| Sensitive data disclosure | FTI, taxpayer identifiers, or staff data leave the Agency in a prompt, a model log, or output. | OWASP LLM02; ATLAS AML.T0057 LLM Data Leakage; AI 600-1 Section 2.4 | AIS-01 (redaction), AIS-02 (approved boundary) |
| Improper output handling | Model output is trusted as code, markup, a query, or a command and executed downstream. | OWASP LLM05 | AIS-04 |
| Excessive agency | The model can close alerts, change rules, or call tools, so a manipulated model takes real action. | OWASP LLM06; ATLAS AML.T0053 AI Agent Tool Invocation | AIS-05, AIS-06 |
| Poisoning of the feedback loop | Analyst labels or retrieved content that later tune prompts, rules, or models are seeded with false patterns so that real misuse looks normal. | OWASP LLM04 Data and Model Poisoning; ATLAS AML.T0020 Poison Training Data and AML.T0070 RAG Poisoning | AIS-08 (fixed, versioned evaluation set), AIS-07 (provenance of labels), AIS-11 |
| Supply chain compromise | A tampered model file, library, or hosted model changes behavior or leaks data. | OWASP LLM03 Supply Chain; ATLAS AML.T0018 Manipulate AI Model and AML.T0058 Publish Poisoned Models; AI 600-1 Section 2.12 | AIS-11, AIS-02 |
| System prompt leakage | Instructions or embedded secrets are extracted from the prompt. | OWASP LLM07; ATLAS AML.T0056 Extract LLM System Prompt | AIS-06 (no secrets in prompts), AIS-01 |
| Confabulation | The model states a plausible but false rationale, such as a prior alert that did not happen. | OWASP LLM09 Misinformation; AI 600-1 Section 2.2 | AIS-04 (checked against source facts), AIS-08 |
| Over-reliance and alert fatigue | Analysts accept fluent summaries without checking, or tune out the tool. | AI 600-1 Section 2.7 Human-AI Configuration | AIS-05, AIS-13, AIS-08 (override review) |
| Evasion by a knowledgeable insider | A person who knows the tool crafts activity to look benign to the model, or to fall below rule thresholds. | ATLAS AML.T0043 Craft Adversarial Data | AIS-10 (red-team tests), AIS-05 (rules set the floor) |
| Audit log tampering | An attacker or insider edits the record of what the tool recommended and who decided. | NIST SP 800-53 AU-9 | AIS-07 (hash chain and trusted checkpoint) |
| Unbounded consumption | Crafted or voluminous input drives cost or denial of service on the model host. | OWASP LLM10 Unbounded Consumption | AIS-06 (limits), AIS-04 (fallback keeps triage running), AIS-12 |

## Design implications

- **Assume injection will sometimes work.** The defense is not a better prompt. It is a model with no tools, a bounded output schema, a deterministic fallback, and a priority floor that model output cannot lower.
- **Treat content that tries to instruct the model as a signal.** Text in a user agent field that addresses the model is evidence of intent, and it should raise an alert's attention.
- **Keep learning loops human-gated.** Only analyst-approved labels may feed back into evaluation sets, and the evaluation set that measures the tool should not be one the tool can influence.

## Sources

Accessed 2026-12-17.

- OWASP Top 10 for LLM Applications 2025 (IDs and titles read): <https://genai.owasp.org/llm-top-10/>
- MITRE ATLAS (technique IDs and names confirmed in the ATLAS data): <https://github.com/mitre-atlas/atlas-data> and <https://atlas.mitre.org/>
- NIST AI 600-1, Generative AI Profile (Sections 2.2, 2.4, 2.7, 2.9, and 2.12 read): <https://nvlpubs.nist.gov/nistpubs/ai/NIST.AI.600-1.pdf>
- CISA, NSA, and partners, Deploying AI Systems Securely (April 2024): <https://www.cisa.gov/news-events/alerts/2024/04/15/joint-guidance-deploying-ai-systems-securely>
