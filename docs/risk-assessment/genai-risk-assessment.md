# Generative AI risk assessment: alert enrichment for taxpayer record access

Assessment date 2026-12-17. System: the UNAX alert enrichment pipeline in this repository, as intended for use by the State Tax Agency (the Agency), a fictional agency.

This assessment is modeled on the structure of California's SIMM 5305-F, Generative Artificial Intelligence Risk Assessment (March 2024 edition, which is the edition read for this document). It follows the form's Part 1 and Part 2 sections in order. It is not a filed or signed state form, and the signature blocks are left open for the Agency's officers. CDT has published later editions of the form, so an agency filing should use the current official version and carry these answers into it.

Safeguards are referenced by control ID from the [AI security standard](../standard/ai-security-standard.md) (AIS-01 through AIS-13).

## Part 1: risk level determination

### Section 1: GenAI description and use case

**(a) Use case, current process, and desired outcome.** Analysts review alerts from rules that detect unauthorized access to taxpayer records (UNAX) in enterprise audit logs, such as a lookup outside a caseload, access to a household member's account, and bulk access after hours. Today an analyst gathers context by hand for each alert: who the person is, what the account is, whether threat intelligence applies, and how the event compares with normal activity. The tool assembles that context, asks a language model to summarize it and recommend a priority and next step, and presents the result to the analyst. The desired outcome is faster, more consistent triage with no loss of detections.

**(b) Other options considered.** The research brief [AI options for security operations](../research/ai-secops-options.md) compares commercial SIEM assistants, self-hosted open-weight models, and government-region model services. The baseline alternative is deterministic enrichment with no model, which the tool keeps as its fallback and as the benchmark that the AI path must beat (AIS-04 and AIS-08).

**(c) Shared or procured with other entities.** Not shared. A model host, if procured, would be a third party and falls under AIS-02 and AIS-11.

**(d) Data sharing agreement.** Not applicable for a single-agency system. Any contractor access to FTI requires the contract language and notifications that Publication 1075 sets (Sections 1.9.4 and 2.C.9).

**(e) Privacy Threshold Assessment and Privacy Impact Assessment (SIMM 5310-C) completed?** No. These are to be completed by the Agency's privacy officer before any production data is used. The form directs that an answer of No sets the risk level to High, so this assessment treats the level as High until they are done.

**(f) Justification if No.** The documents depend on the Agency's actual data flows and model host, which are not yet chosen. The evaluation in this repository uses synthetic records only.

**(g) Funding.** To be determined by the Agency. Cost drivers are model hosting or per-token charges, analyst review time, evaluation labeling, and annual testing.

**(h) Ongoing costs contingent on a future budget change proposal.** To be determined by the Agency.

### Data types involved

| Data | Where it appears | Classification | Reaches the model? |
| --- | --- | --- | --- |
| Federal tax information (FTI) | Source audit logs and taxpayer records | Confidential, Publication 1075 | No. Identifiers are removed before the request (AIS-01). |
| Taxpayer personal information | Account identifiers, names, tax identifiers, addresses | Confidential personal information | No. Redacted and re-checked at the model boundary (AIS-01). |
| Staff personal information | Employee identifiers, roles, status | Personal information | Role and status only. Direct identifiers are removed. |
| Free-text fields | User agent strings, ticket notes | Untrusted, may contain any of the above | Redacted, length-limited, and tagged as untrusted (AIS-01, AIS-03). |
| Threat intelligence | Known-exploited vulnerability list, bad IP lists | Public | Yes. |
| Rule output | Rule ID, severity, technique | Internal | Yes. |

### GenAI risk level

SIMM 5305-F sets the level from two factors: the type of information and the expected use of the output.

- **Information type.** The source data is FTI and personal information, which the form places in the High (Red) tier. The payload that reaches the model is designed to carry neither, which on its own would sit in the Moderate tier (non-identifying information that is potentially human related).
- **Expected use.** The output informs the priority of an internal security investigation of staff conduct. It does not decide a benefit or a taxpayer outcome, and an analyst decides every consequential action (AIS-05).

**Determination: High.** The privacy assessments are incomplete, which sets High under the form's own rule, and the system processes FTI-bearing logs even though redaction keeps FTI out of the prompt. Redaction is treated as a safeguard that reduces residual risk, and not as a reason to lower the level. Because the level is High, Part 2 applies, and CDT consultation would be required before any procurement.

**Signatures (Part 1).** Chief Information Officer: ________  Date: ________. Information Security Officer: ________  Date: ________.

## Part 2: moderate and high risk systems

### Section 1: mandatory quality, security, and safety controls

The form requires every control to be met. The status shown is for the intended design. "Design" means the tool is built to satisfy it, "Agency" means the Agency must supply it, and "Open" means evidence is still needed.

| Form control (abbreviated) | Status | How it is met or what remains | AIS |
| --- | --- | --- | --- |
| Human verification of output accuracy | Design | The analyst reviews every recommendation and approves each action. | 05, 04 |
| No impact on physical equipment affecting public safety | Design | The tool has no connection to physical systems. | 06 |
| No adverse effect on State resources and services | Design | A failure falls back to rule-based triage, and the tool is read-only against sources. | 04, 06 |
| Reporting to the federal government if the system poses a national risk | Agency | Not expected to apply to enrichment of internal alerts. The ISO confirms. | 09 |
| State-owned user accounts for audit and logging | Agency | Analysts use individual state accounts, and every action is logged. | 07 |
| Business services not contingent on the system | Design | Detection and triage continue without the model. | 04 |
| Data loss prevention analyzes input and training data | Open | Redaction runs before the call. The Agency's DLP integration must be confirmed. | 01 |
| FIPS and NIST SP 800-53 used for the security program | Agency | The standard maps each control to 800-53 Rev. 5. | all |
| Security controls follow SIMM 5300-A and SAM 5300.5 | Agency | Agency baseline applies. | all |
| Cloud systems follow SAM 4893.1 (United States data and access) | Open | Applies if a cloud host is chosen. Self-hosting avoids the question. | 02 |
| Remote access uses multifactor authentication | Agency | Inherited from the Agency's remote access service. | 06 |
| Confidential data encrypted per SAM 5350.1 and SIMM 5305-A | Agency | Encryption at rest and in transit for the store, log, and model host. | 01, 02 |
| Zero-trust architecture per Government Code 11549.45 | Agency | Inherited from the Agency environment. | 06 |
| Data not sold to data brokers (Civil Code 1798.99.80 to 1798.99.89) | Design | No external recipient exists. Contracts must prohibit it. | 02, 11 |
| Prompts not stored by the vendor for future prompt engineering | Open | Contract and configuration requirement for any vendor host. | 02 |
| Output owned by the State | Agency | Contract term. | 11 |
| Opt out of data collection and model training | Open | Contract and configuration requirement for any vendor host. | 02, 11 |
| Output does not infringe copyright or IP | Design | Output is short structured text about the Agency's own events. | 04 |
| System does not spoof, defraud, or impersonate | Design | The tool produces internal triage notes only. | 05 |
| System avoids illicit or controversial content | Design | Output is constrained to a schema. | 04 |
| No improper large-scale monitoring or tracking of individuals | Open | See the note below. | 05, 09 |
| Sufficient training for stakeholders | Agency | Required before analyst access. | 13 |

The monitoring control needs a plain statement. The system exists to monitor access to taxpayer records, and that inevitably involves staff activity. The control is met when monitoring is limited to access to protected records, tied to a documented business purpose, covered by the Agency's acceptable use policy, and reviewed by the privacy officer. The privacy assessment must record this.

### Section 2: vendor details

- **(a) Designed, developed, deployed, or maintained by a vendor?** The enrichment code is agency-maintained. The model is a third-party component, either open-weight and self-hosted or vendor-hosted, and the choice has not been made.
- **(b) How the solution on state infrastructure is tested.** A labeled evaluation set measures precision and recall against the deterministic baseline, an injection test set covers hostile content in each untrusted field, and failure injection covers malformed model output (AIS-04, AIS-08, AIS-10).
- **(c) Vendor access to the system owner.** None for a self-hosted model. For a vendor host, access must be contractual, logged, and limited (AIS-02).
- **(d) Model types and purpose.** A large language model is used for one task: summarizing redacted event context and returning a schema-bound priority recommendation. No model is used to detect events, which stays with deterministic rules.

### Section 3: transparency

- **(a) How users learn they are interacting with GenAI.** Every enrichment is recorded and presented as model generated, with the model name and version.
- **(b) How the system and its data are audited.** A hash-chained log records each request digest, validated response or fallback reason, and analyst decision, and a verifier detects alteration (AIS-07).
- **(c) How output is disclosed as GenAI.** Presentation to the analyst labels it. Output is not published or sent to taxpayers.
- **(d) How errors are corrected or appealed.** An analyst rejects or overrides a recommendation and records a reason. Staff who are the subject of an alert follow the Agency's existing personnel and investigation process, in which the AI output is not evidence by itself.
- **(e) Data output standards.** A human reviews output before use (checked). The State owns output (to be confirmed in any vendor contract).
- **(f) Level of autonomy.** Option 3: the system produces recommendations but cannot act without human intervention.

### Section 4: human oversight and monitoring

- **(a) Identifying hallucinations and accuracy.** Output is schema constrained and cross-checked against the rule output and the facts in the request. The analyst can accept, reject, or correct, and the fallback rate and override rate are tracked (AIS-04, AIS-05, AIS-08).
- **(b) Public access and audience.** Not public. The audience is the Agency's security analysts. The people affected are Agency staff who access taxpayer records, and, indirectly, taxpayers whose records are protected.
- **(c) Verifying that the risk level has not changed.** Any change of model, prompt, data source, or use triggers reassessment, and the quarterly measurement checks for drift (AIS-08, AIS-09).
- **(d) Logs in a non-proprietary format for a SIEM.** Yes. The audit log is hash-chained JSON Lines, one record per line, which a SIEM can ingest (AIS-07).

### Section 5: ensuring equity

- **(a) Decisions affecting housing, education, employment, credit, health care, or criminal justice.** The output prioritizes an internal investigation that could lead to a personnel inquiry. It makes no such decision, and a person decides every action. Because an investigation can affect employment, the Agency's personnel process applies, and AI output is not evidence by itself.
- **(b) Factors in diversity, equity, inclusion, or accessibility.** No. The prompt carries no protected characteristics. The evaluation should check that alert rates and priorities do not differ by role or work location in ways the rules do not explain.
- **(c) Impact on minors.** No.
- **(d) Impact on the environment.** No beyond compute use.

### Section 6: FIPS 199 categorization

| Objective | Level | Descriptor |
| --- | --- | --- |
| Confidentiality | High | The system's source data includes FTI and personal information. |
| Integrity | Moderate | Corrupted rules or recommendations could hide misuse of records, and analysts and rules are a second check. |
| Availability | Low | Triage continues manually or by rules if the system is down. |
| Overall (high watermark) | High | Follows confidentiality. |

### Section 7: signatures

Agency Information Officer: ________  Date: ________. Agency Information Security Officer: ________  Date: ________.

## Risks from NIST AI 600-1 and safeguards

NIST AI 600-1 (July 2024) names 12 risks that are unique to or amplified by generative AI. The table covers each one for this system. Residual risk is the assessor's judgment after the listed safeguards, on a Low, Moderate, High scale.

| Risk (Section) | How it applies here | Inherent | Safeguards | Residual |
| --- | --- | --- | --- | --- |
| Confabulation (2.2) | The model invents context or a rationale for an alert. | High | Schema output, cross-check to rule facts, deterministic fallback, analyst approval, measured fidelity (AIS-04, 05, 08) | Low |
| Data privacy (2.4) | Taxpayer or staff data reaches a model or its logs. | High | Redaction and boundary verification, approved model boundary, no vendor retention (AIS-01, 02) | Moderate until the host and contract are chosen |
| Information security (2.9) | Prompt injection through log fields, data leakage, and model compromise. | High | Untrusted-input handling, least privilege, red-team tests, no tools for the model (AIS-03, 06, 10) | Moderate |
| Human-AI configuration (2.7) | Over-reliance on fluent output, or alert fatigue that hides a real problem. | High | Priority floor, analyst approval, training, override review (AIS-05, 13) | Moderate |
| Information integrity (2.8) | False or misleading summaries enter case files. | Moderate | Labeled as model generated, not evidence, source facts shown beside the summary (AIS-04, 05, 07) | Low |
| Value chain and component integration (2.12) | Compromised or changed model, library, or vendor. | Moderate | Version pinning, digest checks, vendor review, contract terms (AIS-11) | Moderate |
| Harmful bias and homogenization (2.6) | Priorities differ by role or group without a rule basis. | Moderate | Rule-first detection, fairness check in evaluation, equity review (AIS-08, 09) | Low |
| Intellectual property (2.10) | Output reproduces protected text. | Low | Short structured output about Agency events | Low |
| Dangerous, violent, or hateful content (2.3) | Not expected from a constrained triage task. | Low | Schema constraint (AIS-04) | Low |
| Obscene, degrading, or abusive content (2.11) | Not expected, but free text from logs could include it. | Low | Schema constraint, length limits (AIS-03, 04) | Low |
| CBRN information or capabilities (2.1) | Not applicable to the use case. | Low | Task restriction | Low |
| Environmental impacts (2.5) | Compute for inference. | Low | Small, bounded requests | Low |

## Residual risk and decision

The two largest residual risks are the data privacy and supply chain risks that depend on a hosting decision not yet made, and the information security risk from prompt injection, which no control removes. Both are acceptable for a pilot only under these conditions.

1. The pilot uses a model inside an approved boundary, preferably self-hosted, and no FTI leaves the Agency's control (AIS-02).
2. The Privacy Threshold Assessment and Privacy Impact Assessment are complete and attached (AIS-09).
3. The priority floor and analyst approval are enabled and tested (AIS-05).
4. Baseline fidelity is measured, and the AI path is turned on only if it matches or beats the deterministic baseline (AIS-08).
5. The red-team test set passes, and the incident plan covers AI failure (AIS-10, 12).

**Proposed decision: proceed to a limited pilot, subject to the conditions above and the ISO's approval.** The decision record is open.

Decision: ________  Date: ________  Approved by (ISO): ________

## Next steps

1. Complete the Privacy Threshold Assessment and Privacy Impact Assessment (SIMM 5310-C).
2. Choose the model host and settle the contract terms for retention and training opt-out.
3. Run the baseline evaluation and set thresholds.
4. Move these answers into the current official SIMM 5305-F edition for any filing.

## Sources

Accessed 2026-12-17.

- SIMM 5305-F, Generative Artificial Intelligence Risk Assessment, March 2024 edition (structure, Table 2, and Part 1 and Part 2 sections read in full): <https://cdt.ca.gov/policy/simm/>
- California SAM 4986.9, GenAI procurement (A.6 sets the SIMM 5305-F requirement before award): <https://www.dgs.ca.gov/Resources/SAM/TOC/4900/4986-9>
- NIST AI 600-1, Generative AI Profile (July 2024; risk names and section numbers read in Section 2): <https://nvlpubs.nist.gov/nistpubs/ai/NIST.AI.600-1.pdf>
- IRS Publication 1075, Rev. 11-2021: <https://www.irs.gov/pub/irs-pdf/p1075.pdf>
