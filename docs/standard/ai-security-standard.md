# AI security standard for security operations

Version 1.0, 2026-12-17. Applies to the State Tax Agency (the Agency), a fictional agency used to frame the requirements.

## Purpose

Security operations teams are adopting language models to enrich and prioritize alerts. Alerts about taxpayer record access are built from the most sensitive data the Agency holds: federal tax information (FTI) and personal information about taxpayers and staff. This standard sets the minimum controls for using AI in that work so that an AI component helps responders move faster without becoming a new path for disclosure, a new attack surface, or an unaccountable decision maker.

The standard has 13 controls, numbered AIS-01 through AIS-13. Each control has a requirement written as a "shall" statement, the reason for it, how to verify it, and its mappings to state, federal, and industry frameworks. The full mapping, with links, is in [control-mapping.csv](control-mapping.csv).

## Scope

The standard applies to any system that sends Agency security data to a generative AI model or acts on model output. Examples are alert enrichment, triage summaries, query generation, and investigation assistants. It covers the model, the prompts and retrieved content, the code around the model, the audit trail, and the people who use the output.

The standard does not govern general office productivity use of AI. That use is assessed under CDT's separate general office productivity form. It also does not replace Internal Revenue Service (IRS) Publication 1075 or California's State Administrative Manual (SAM). Where this standard and either of those documents differ, the stricter requirement applies.

The reference tool in this repository, an enrichment pipeline for unauthorized access (UNAX) alerts, is the worked example for the controls. UNAX is the browsing of taxpayer records without a business need, and Publication 1075 requires auditing controls that can detect it (Section 2.C.1).

## Roles

| Role | Responsibility |
| --- | --- |
| Information Security Officer (ISO) | Owns this standard, approves deployments, and signs the risk assessment. |
| System owner | Accountable for one AI-enabled system, its risk assessment, its measurements, and its change control. |
| Privacy officer | Reviews the Privacy Threshold Assessment and Privacy Impact Assessment, and approves what data may reach a model. |
| Detection engineer | Builds and tunes deterministic rules, the redaction layer, and the evaluation set. |
| Analyst | Reviews AI recommendations, makes every consequential decision, and records overrides. |
| AI governance team | A multidisciplinary group of security, privacy, legal, and business staff that monitors AI risk across the lifecycle, as SAM 4986.9 (A.8) requires for GenAI procurements. |

## Definitions

- **FTI**: federal tax returns and return information received from the IRS or a secondary source, as defined in Publication 1075.
- **Model boundary**: the set of systems, networks, and people that can see data sent to a model, including the model host, its logs, and its operators.
- **Consequential action**: any action that changes a person's standing, employment, access, or case status, or that closes, suppresses, or demotes a high-severity alert.
- **Priority floor**: a deterministic minimum priority that a rule assigns to an alert and that AI output cannot lower without an analyst override.

## Controls

### AIS-01 Minimize and redact taxpayer and personal data before any model call

**Control statement.** Systems shall remove or replace taxpayer identifiers, FTI, and personal data in every payload before it reaches a model, shall send only the fields the task needs, and shall verify the outgoing payload against the same patterns so that a miss stops the call.

**Rationale.** Redaction is the strongest control against disclosure because it does not depend on the model behaving well. Publication 1075 limits FTI to authorized uses (Section 1.2), and SAM 5310.2 and 5310.3 limit collection, use, and disclosure of personal information.

**How to verify.**

- Review the field allowlist for each prompt and confirm every field has a stated need.
- Run a test corpus with seeded identifiers (names, tax identifiers, addresses, email, IP addresses, and look-alike or obfuscated variants) and confirm none appear in the recorded request.
- Confirm that a failed verification blocks the call and is logged, instead of sending a partial payload.

**Mappings.** Publication 1075 Section 1.2; NIST SP 800-53 SC-28, SI-12, PT-2; SAM 5310.2, 5310.3; OWASP LLM02 Sensitive Information Disclosure; NIST AI 600-1 Section 2.4 Data Privacy; MITRE ATLAS AML.T0057 LLM Data Leakage.

### AIS-02 Approved model boundary: FTI only to models inside an approved boundary

**Control statement.** FTI and data derived from it shall be sent only to models hosted inside a boundary the ISO has approved in writing. For a cloud boundary, that approval shall rest on FedRAMP authorization, onshore data and support access, FIPS 140 encryption in transit and at rest, a contract that carries the Publication 1075 safeguarding language, and notice to the IRS Office of Safeguards before FTI enters the environment.

**Rationale.** A model API is a disclosure to whoever operates it. Publication 1075 Section 3.3.1 sets mandatory cloud conditions for FTI, and Section 1.9.4 requires notice before FTI is re-disclosed to a contractor. FedRAMP authorization is necessary but not sufficient, because the contract and notification conditions apply as well.

**How to verify.**

- Keep a register of approved model endpoints with the boundary owner, authorization evidence, data location, and contract reference.
- Block egress to every endpoint not on the register, and test the block.
- Confirm that the vendor does not retain prompts, train on them, or use them for abuse review without the Agency's agreement.

**Mappings.** SAM 5305.8, 5315.1, 5315.8, and 4986.9; Publication 1075 Sections 1.9.4, 2.C.7, 2.C.9, and 3.3.1; NIST SP 800-53 SA-9, SC-7, CA-3; CISA and NSA, Deploying AI Systems Securely ("Secure the deployment environment").

### AIS-03 Treat log fields and retrieved content as untrusted; defend against prompt injection

**Control statement.** Systems shall treat every log field, ticket note, document, and retrieved passage as untrusted data. They shall normalize it, delimit and label it as data in the prompt, never place it in the instruction channel, and detect and flag content that tries to give the model instructions.

**Rationale.** Attackers, including the insiders a UNAX detection is meant to catch, control some log fields, such as a user agent string or a free-text note. Those fields can carry instructions that the model may follow. This is indirect prompt injection, and no prompt wording eliminates it, so the design must assume it will sometimes work.

**How to verify.**

- Maintain an injection test set that includes instructions in each untrusted field, hidden Unicode characters, and look-alike text, and run it on every change.
- Confirm that a detected injection attempt raises the alert's attention and does not lower it.
- Confirm that the model has no tools or write access that an injected instruction could use (see AIS-06).

**Mappings.** NIST SP 800-53 SI-10; OWASP LLM01 Prompt Injection; MITRE ATLAS AML.T0051 LLM Prompt Injection (sub-techniques .000 Direct and .001 Indirect); NIST AI 600-1 Section 2.9 Information Security.

### AIS-04 Schema-constrain and validate model output; deterministic fallback

**Control statement.** Model output shall be requested in a fixed schema and validated against it, including value ranges, allowed enumerations, and length limits, before any component uses it. Output that fails validation shall be discarded, and the system shall fall back to the deterministic result from the detection rules.

**Rationale.** Free-form model text can carry injected content, invented facts, or markup that downstream systems misinterpret. A schema turns the model into a bounded function, and a deterministic fallback means a model failure degrades the tool to its rule-based baseline instead of stopping the SOC.

**How to verify.**

- Feed malformed, truncated, oversized, and adversarial outputs and confirm the fallback path produces a valid result.
- Confirm that output is rendered as text, not as markup or code, in analyst interfaces.
- Track the fallback rate over time and investigate increases.

**Mappings.** NIST SP 800-53 SI-10, SI-15; OWASP LLM05 Improper Output Handling and LLM09 Misinformation; NIST AI 600-1 Section 2.2 Confabulation.

### AIS-05 AI recommends, a person decides consequential actions

**Control statement.** AI output shall be advisory. A named analyst shall approve every consequential action. The AI shall not close, suppress, or lower the priority of an alert below its rule-assigned priority floor, and an analyst override of the floor shall be recorded with a reason.

**Rationale.** A model can be wrong, manipulated, or confidently incomplete. Keeping people in the decision keeps accountability with people, and the priority floor means an error in the model cannot hide a serious detection. SIMM 5305-F lists "produces recommendations but cannot act without human intervention" as one of its levels of autonomy.

**How to verify.**

- Confirm there is no code path from model output to a state change that skips analyst approval.
- Test that a high-severity rule hit keeps at least its floor priority regardless of model output. A recommendation below the floor shall be rejected, the rule priority used, and the event logged as a fallback.
- Review the override log monthly for patterns.

**Mappings.** NIST SP 800-53 AC-6; OWASP LLM06 Excessive Agency; NIST AI RMF 1.0 Govern; NIST AI 600-1 Section 2.7 Human-AI Configuration; SIMM 5305-F Part 2, Section 3(f).

### AIS-06 Least-privilege access for AI components and agents

**Control statement.** Each AI component shall run under its own identity with the minimum read access its task needs, no write access to source systems, and no ability to call tools or networks beyond an explicit allowlist. Credentials shall be short-lived, held outside prompts, and reviewed at least quarterly.

**Rationale.** If an injected instruction does take effect, least privilege bounds the damage. Components that can only read a redacted extract and return a validated record have little to abuse.

**How to verify.**

- List the permissions, tools, and network destinations of each component and compare them with the stated need.
- Attempt a write, an out-of-allowlist call, and a read of an unrelated table from each component and confirm each is refused.
- Confirm that secrets never appear in prompts or logs.

**Mappings.** NIST SP 800-53 AC-3, AC-6; OWASP LLM06 Excessive Agency; MITRE ATLAS AML.T0053 AI Agent Tool Invocation; Publication 1075 Section 4.1; CISA and NSA, Deploying AI Systems Securely ("Enforce strict access controls").

### AIS-07 Tamper-evident audit log of every AI recommendation and human decision

**Control statement.** The system shall record, for every enrichment, the redacted input or its digest, the model and version, the prompt version, the validated output or the fallback reason, and every analyst action with the analyst identity and time. Records shall be chained cryptographically so that alteration or deletion is detectable, and shall be kept in a format a security information and event management (SIEM) tool can ingest.

**Rationale.** Responders, auditors, and the IRS may ask what the tool recommended and who decided. Publication 1075 requires auditing controls on systems that handle FTI (Section 2.C.1 and Section 4.3), and SAM 5335.2 sets auditable events. A hash chain makes silent edits visible without special infrastructure.

**How to verify.**

- Run the log verifier against an intact log and against logs with an edited, removed, reordered, and truncated record, and confirm the last four fail. Truncation is detectable only against a head hash held outside the log, so the owner shall keep a trusted checkpoint.
- Reconstruct any alert's full history from the log alone.
- Confirm retention matches the Agency's retention schedule and that the log is itself access-controlled.

**Mappings.** NIST SP 800-53 AU-2, AU-3, AU-9, AU-10, AU-12; Publication 1075 Sections 2.C.1 and 4.3; SAM 5335.2; SIMM 5305-F Part 2, Section 4(d).

### AIS-08 Measure detection fidelity before use and on a schedule

**Control statement.** Before use, and at least quarterly afterward, the system owner shall measure precision and recall of the combined detection and enrichment pipeline against a labeled evaluation set, shall compare it with the deterministic baseline, and shall record the result. A result below the owner's published thresholds, or a material change in the model, rules, or data, shall trigger review.

**Rationale.** "It seems to help" is not evidence. Measurement shows whether the AI improves triage over the rules alone, and it detects drift, such as a model update that changes behavior.

**How to verify.**

- Confirm the evaluation set has labeled positives, hard negatives, and injection cases, and that it is versioned.
- Re-run the evaluation after every model or prompt change and archive the results.
- Confirm that thresholds and decisions to proceed or roll back are documented.

**Mappings.** NIST SP 800-53 CA-7, SI-4; NIST AI RMF 1.0 Measure; SAM 5335.1; SIMM 5305-F Part 2, Section 4(c); CISA and NSA, Deploying AI Systems Securely ("Actively monitor model behavior").

### AIS-09 Risk assessment before deployment

**Control statement.** Before any AI system touches production security data, the system owner shall complete a risk assessment that follows the structure of SIMM 5305-F, shall complete a Privacy Threshold Assessment and Privacy Impact Assessment, and shall have the ISO approve the result. The assessment shall be repeated when the use, data, model, or vendor changes.

**Rationale.** SAM 4986.9 requires a SIMM 5305-F assessment before a GenAI procurement award, and the form sets the risk level to High if no privacy assessment exists. Doing the assessment early surfaces boundary and data questions while they are cheap to change.

**How to verify.**

- Confirm a dated assessment exists for the current version of the system and names its risk level.
- Confirm that each mandatory control in the assessment traces to a control in this standard and to evidence.
- Confirm the privacy assessment is attached.

**Mappings.** SIMM 5305-F (Parts 1 and 2); SAM 4986.9 (A.6 and A.7), 5305.6, 5305.7, 5310.8; NIST SP 800-53 RA-3; NIST AI RMF 1.0 Map; Publication 1075 Section 3.3.1 (annual assessment for cloud use); California Executive Order N-12-23.

### AIS-10 Adversarial and red-team testing

**Control statement.** Before deployment and at least annually, the Agency shall test each AI-enabled system against the attacks that apply to it, including prompt injection, data leakage, output manipulation, and evasion by an insider who knows the system, and shall track every finding to closure.

**Rationale.** Attack techniques against AI systems change faster than annual audits. A standing test set, based on a public catalog, keeps the testing concrete and repeatable.

**How to verify.**

- Confirm the test plan names the ATLAS techniques and OWASP risks it covers.
- Confirm findings, fixes, and retests are recorded.
- Confirm that new injection samples from real incidents are added to the regression set.

**Mappings.** NIST SP 800-53 CA-8, RA-5; MITRE ATLAS; OWASP Top 10 for LLM Applications 2025; CISA and NSA, Deploying AI Systems Securely ("Conduct audits and penetration testing").

### AIS-11 Vet models, vendors, and AI supply chain

**Control statement.** Models, model hosts, libraries, prompts, datasets, and vendors shall be inventoried, reviewed before adoption, and pinned to specific versions. Model files shall come from a verified source and be checked against a published digest, and the contract shall require incident notification, log access, and disclosure of subprocessors.

**Rationale.** A model is software with data baked in. A poisoned or substituted model, a compromised dependency, or a vendor change in data handling can undo every other control.

**How to verify.**

- Review the inventory for owner, version, source, license, and last review date.
- Confirm integrity checks run on model files and dependencies.
- Confirm contracts include the clauses SAM 4986.9 (B.1 through B.4) lists for moderate and high risk GenAI uses.

**Mappings.** NIST SP 800-53 SR-3, SR-6, SA-9; OWASP LLM03 Supply Chain; NIST AI 600-1 Section 2.12 Value Chain and Component Integration; SAM 4986.9 (B), 5305.8, 5315.1; MITRE ATLAS AML.T0018 Manipulate AI Model and AML.T0058 Publish Poisoned Models; Publication 1075 Section 1.9.4.

### AIS-12 Incident response for AI failure or misuse

**Control statement.** The incident response plan shall cover AI failure and misuse, including disclosure of FTI to a model, a successful injection, a wrong recommendation that led to a missed or wrongly handled alert, and a compromised model or vendor. It shall define who can disable the AI path, shall make the deterministic fallback the safe default, and shall include IRS Office of Safeguards and state notification steps.

**Rationale.** AI incidents will look unfamiliar to responders unless the plan names them. Publication 1075 requires reporting of improper inspections or disclosures of FTI (Section 1.8), and SAM 5340 sets state incident handling and reporting.

**How to verify.**

- Run a tabletop exercise at least annually for one AI scenario and record the actions and gaps.
- Confirm the AI path can be disabled quickly without loss of the baseline detections.
- Confirm the notification contacts and timelines are current.

**Mappings.** NIST SP 800-53 IR-4, IR-8; Publication 1075 Sections 1.8.2, 1.8.3, and 1.8.4; SAM 5340.3, 5340.4; SIMM 5340-A; SAM 4986.9 (B.2).

### AIS-13 Training and documentation for staff who use AI outputs

**Control statement.** Staff who use or administer AI-enabled tools shall complete training before access and annually afterward. The training shall cover what the tool does and never does, how to challenge a recommendation, how to report a problem, and the rules for taxpayer data. The system owner shall maintain current documentation of the tool's purpose, limits, and known failure modes.

**Rationale.** People are the last control. Over-trust in fluent output is a documented risk, and Publication 1075 already requires disclosure awareness training for staff with FTI access (Section 2.D.2).

**How to verify.**

- Confirm training records for all users.
- Confirm documentation is current for the deployed version and reachable from the tool.
- Sample analyst decisions to check that overrides and challenges happen when they should.

**Mappings.** NIST SP 800-53 AT-2, PL-4; Publication 1075 Section 2.D.2; SAM 5320.1, 5320.2; NIST AI 600-1 Section 2.7 Human-AI Configuration; SIMM 5305-F Part 2, Section 1.

## Compliance and exceptions

The ISO may grant a time-limited exception when a control cannot be met. Each exception shall name the compensating control, an owner, and an end date, and shall be recorded with the system's risk assessment. No exception may permit FTI to reach a model outside an approved boundary (AIS-02).

## Next steps

1. Assign the system owner, privacy officer, and AI governance team roles for the first AI-enabled system.
2. Complete the Privacy Threshold Assessment and Privacy Impact Assessment, and then the risk assessment (see [the assessment for the enrichment tool](../risk-assessment/genai-risk-assessment.md)).
3. Confirm the approved model boundary and its contract terms with the IRS Office of Safeguards guidance before any FTI is in scope.
4. Set the fidelity thresholds for AIS-08 from the first evaluation run.

## Sources

Links were accessed on 2026-12-17. A section number appears only where it was read in the source.

- California SAM, Chapter 5300, table of contents (section numbers confirmed there): <https://www.dgs.ca.gov/Resources/SAM/TOC/5300/Chapter-View>
- California SAM 4986.9, GenAI procurement (policy items A.1 through A.8 and B.1 through B.4 read): <https://www.dgs.ca.gov/Resources/SAM/TOC/4900/4986-9>
- SIMM 5305-F, Generative Artificial Intelligence Risk Assessment (March 2024 edition read in full): <https://cdt.ca.gov/policy/simm/>
- California Executive Order N-12-23 (read): <https://www.gov.ca.gov/wp-content/uploads/2023/09/AI-EO-No.12-_-GGN-Signed.pdf>
- IRS Publication 1075 (Rev. 11-2021; table of contents, Sections 1.8, 1.9.4, 2.C.1, 2.D.2, 3.3.1, and Chapter 4 read): <https://www.irs.gov/pub/irs-pdf/p1075.pdf>
- NIST SP 800-53 Rev. 5: <https://doi.org/10.6028/NIST.SP.800-53r5>
- NIST AI RMF 1.0 (NIST AI 100-1): <https://nvlpubs.nist.gov/nistpubs/ai/nist.ai.100-1.pdf>
- NIST AI 600-1, Generative AI Profile (July 2024; Section 2 risk list read): <https://nvlpubs.nist.gov/nistpubs/ai/NIST.AI.600-1.pdf>
- OWASP Top 10 for LLM Applications 2025: <https://genai.owasp.org/llm-top-10/>
- MITRE ATLAS: <https://atlas.mitre.org/> (technique IDs confirmed in the ATLAS data at <https://github.com/mitre-atlas/atlas-data>)
- CISA, NSA, and partners, Deploying AI Systems Securely (April 2024): <https://www.cisa.gov/news-events/alerts/2024/04/15/joint-guidance-deploying-ai-systems-securely>
