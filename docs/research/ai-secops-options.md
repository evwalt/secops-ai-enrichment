# AI options for security operations at a state tax agency

Research brief and recommendation. Facts were gathered from public sources on 2026-12-17 (the access date for every link below). Statements marked **uncertain** could not be confirmed on the primary page, and a buyer should verify them with the vendor in writing before relying on them.

For subsequent research findings, evaluation experiments, and decision criteria, see the [technology watch and decision log](technology-watch.md).

## Question

Which AI capabilities can help the State Tax Agency's security operations center triage alerts about unauthorized access to taxpayer records, given that the source logs contain federal tax information (FTI) and personal information?

## What the constraints are

- **IRS Publication 1075.** FTI may enter a cloud environment only if the cloud holds a FedRAMP authorization (JAB or a federal agency), all FTI and all access and support stay in the United States, data is encrypted in transit and at rest with FIPS 140 validated modules, the contract or service level agreement carries the Publication 1075 controls, customer data is isolated, and the agency notifies the IRS Office of Safeguards at least 45 days beforehand (Section 3.3.1, Rev. 11-2021). Disclosing FTI to a contractor requires prior notice (Section 1.9.4). The publication has no AI-specific text, and its general rules apply to any model that sees FTI.
- **California policy.** SAM 4986.9 requires a SIMM 5305-F risk assessment before any GenAI procurement award, a privacy assessment, and contract security provisions for moderate and high risk uses (A.6, A.7, and B.1 through B.4).
- **Design goal.** Deterministic detections stay the source of truth. AI enriches and explains, and an analyst decides.

FedRAMP authorization is necessary and not sufficient. A service can be authorized and still fail the Agency's needs on data retention, contract language, or the specific feature in scope.

## Options compared

| Option | Where data goes | Authorization status (as found) | SIEM fit | Cost model | Auditability | Guardrail support | Maturity |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Microsoft Security Copilot | Microsoft-operated cloud service | Microsoft documentation states it is not designed for US government clouds, including Azure Government **(uncertain: confirm with Microsoft)** | Strong with Sentinel and Defender | Provisioned Security Compute Units billed by the hour, with overage billed on demand. A per-unit price was not on the pages found. Included units reported for eligible Microsoft 365 E5 and E7 customers **(uncertain)** | Session history and audit in the Microsoft portal | Vendor-managed content safety. Limited customer control of prompts and redaction | Generally available, evolving quickly |
| Microsoft Sentinel built-in AI and UEBA | In the customer's Sentinel workspace | Azure Government holds a FedRAMP High provisional authorization. Sentinel's own scope listing was not confirmed **(uncertain)** | Native | Log ingestion and retention pricing. Analytics features have no separate model charge found | Log-based | Not a generative model. Rule and statistical features, so prompt-injection risk is low | UEBA anomalies, enrichments, and entity pages are GA in Azure Government. Peer and blast-radius enrichments are preview and not in Azure Government |
| Splunk AI Assistant for SPL | Splunk-hosted models | Older documentation says it is not supported on FedRAMP stacks. A Splunk blog says FedRAMP High. Version 2.0 documentation describes limited support with Splunk-hosted models only **(conflicting; uncertain)** | Native to Splunk | Product licensing, terms not found | Splunk audit data | Writes and explains search queries. It does not triage alerts | Mature for query help, not an alert triage tool |
| Google Security Operations with Gemini | Google Cloud | Google Security Operations is announced as authorized for FedRAMP High. Whether the Gemini features inside it are in scope was not confirmed **(uncertain)**. Gemini for Government holds a FedRAMP High (Rev 5) package under the Google Cloud boundary | Native to its own SIEM, connectors for others | Subscription, terms not found | Platform audit logs | Vendor-managed | Mature SIEM, newer generative features |
| Self-hosted open-weight models (Ollama, vLLM) | Agency hardware or an agency-controlled environment | No external authorization needed for the runtime. The Agency's system security plan covers the host. Whether Safeguards review applies depends on where it runs **(confirm with the Office of Safeguards)** | Custom integration through an API or SIEM playbook | Hardware, operations staff, and model evaluation time, no per-token fee | Full. The Agency controls every log | Full. The Agency builds redaction, schema checks, and fallback, as this repository does | Runtimes are mature. Model quality varies and needs measurement |
| Azure OpenAI in Azure Government | Microsoft Azure Government | Microsoft announced FedRAMP High and DoD IL4 and IL5 coverage for the service, including GPT-4o (August 2024). The live model list for Azure Government changes and must be checked | API into Sentinel playbooks and custom code | Per token, plus reserved capacity that is not available by default in Azure Government | Azure logging, Agency-built records | Content filtering plus Agency-built controls | Generally available |
| Amazon Bedrock in AWS GovCloud (US) | AWS GovCloud (US) | Bedrock is FedRAMP High authorized in GovCloud (US-West), announced August 2024. AWS announced that listed Claude and Llama models were FedRAMP High and DoD IL4 and IL5 approved in May 2025, and that OpenAI GPT, GPT OSS, and NVIDIA Nemotron models were added in June 2026 | API from playbooks and custom code | Per token or provisioned throughput | CloudTrail plus Agency-built records | Guardrails feature plus Agency-built controls | Generally available |

## Findings

1. **Commercial assistants fit their own platforms.** Security Copilot, Splunk's assistant, and Google's Gemini features work best inside their vendors' platforms and are priced for that. Their authorization for government use is the main uncertainty, and the Agency would need written scope confirmation for each feature.
2. **Sentinel's non-generative analytics are the lowest-risk first step.** UEBA anomalies and entity pages are generally available in Azure Government. They are not generative, so injection risk is low, though they do not summarize or prioritize in plain language.
3. **Government-region model services are viable for FTI if the contract and notification steps are done.** Azure OpenAI in Azure Government and Amazon Bedrock in GovCloud both report FedRAMP High coverage. The Agency would still need the Publication 1075 contract language, FIPS 140 encryption, United States-only access, data isolation, and the 45-day notice.
4. **Self-hosting keeps FTI inside the Agency's own boundary and gives full control of the guardrails.** The cost is operational work and model evaluation. Open-weight runtimes such as Ollama (MIT license) and vLLM (Apache-2.0) are mature, and each model has its own license that must be checked.
5. **Whatever the host, the controls in the AI security standard apply.** Redaction before the call, untrusted-input handling, schema validation with a deterministic fallback, analyst approval, and a tamper-evident log are the Agency's job and do not come from the vendor.

## Recommendation

1. Keep deterministic detections as the source of truth.
2. For anything that touches FTI, use a model inside a boundary the Agency controls or has approved: self-hosted first, with a government-region service as the second choice once the contract and Safeguards steps are complete.
3. Use AI for enrichment and explanation, with analyst approval and a priority floor, and measure it against the rule-only baseline.
4. Add Sentinel-style UEBA as a separate, non-generative signal.
5. Do not send FTI-bearing data to a commercial assistant whose government authorization or feature scope is unconfirmed.

## Pilot roadmap

| Phase | Work | Success measures |
| --- | --- | --- |
| Days 0 to 30 | Complete the privacy and risk assessments. Choose the model host. Build the labeled evaluation set. Run the rule-only baseline on historical, redacted alerts. Stand up the audit log and checkpoint. | Baseline precision and recall recorded. Zero identifiers found in recorded model requests across a seeded test corpus. Injection test set defined. |
| Days 31 to 60 | Run the enrichment in shadow mode so that analysts see rule alerts as today and the AI output is recorded but not shown. Compare with analyst outcomes. Run the red-team set. | AI path meets or beats baseline precision and recall at the owner's thresholds. No priority below the floor is accepted. Fallback rate within the agreed ceiling. Red-team findings closed or accepted by the ISO. |
| Days 61 to 90 | Show recommendations to a small group of analysts with approval required. Collect overrides and time measurements. Hold the incident tabletop. | Median triage time per alert falls against the baseline measured in days 0 to 30. Analyst override rate and its reasons reviewed. Audit chain verifies on every weekly run. Go or no-go decision documented by the ISO. |

The thresholds are set by the system owner from the day 30 baseline and are not fixed here. Success is measured on detection fidelity (precision and recall against labels) and analyst time (median time to a triage decision), and a faster result that lowers fidelity is not a success.

## Next steps

1. Request written FedRAMP scope and data-handling terms from any vendor on the shortlist.
2. Ask the IRS Office of Safeguards how it views a self-hosted model on agency hardware.
3. Select two or three open-weight models and run the evaluation set on each.
4. Confirm current Azure Government and GovCloud model lists on the day of any decision, since both change often.

## Sources

Accessed 2026-12-17. Search results were used to find several of these pages, and where a page was not opened in full, the item above is marked uncertain.

- IRS Publication 1075 (Rev. 11-2021), Sections 1.9.4 and 3.3.1 (read): <https://www.irs.gov/pub/irs-pdf/p1075.pdf>
- California SAM 4986.9 (read): <https://www.dgs.ca.gov/Resources/SAM/TOC/4900/4986-9>
- Microsoft Security Copilot, Security Compute Units and capacity: <https://learn.microsoft.com/security-copilot/security-compute-units-capacity>
- Microsoft Security Copilot, get started (government cloud statement as quoted in search results): <https://learn.microsoft.com/copilot/security/get-started-security-copilot>
- Microsoft Sentinel feature support by cloud (read; page dated 2026-12-05): <https://learn.microsoft.com/en-us/azure/sentinel/feature-availability>
- Azure services in FedRAMP audit scope: <https://learn.microsoft.com/en-us/azure/azure-government/compliance/azure-services-in-fedramp-auditscope>
- Azure OpenAI in Azure Government, FedRAMP High announcement (August 2024): <https://devblogs.microsoft.com/azuregov/azure-openai-fedramp-high-for-government>
- Azure OpenAI Service and features in Azure Government: <https://learn.microsoft.com/en-us/azure/ai-services/openai/azure-government>
- Amazon Bedrock in AWS GovCloud (US): <https://docs.aws.amazon.com/govcloud-us/latest/UserGuide/govcloud-bedrock.html>
- Amazon Bedrock models, FedRAMP High and DoD IL4 and IL5 (May 2025): <https://aws.amazon.com/about-aws/whats-new/2025/05/amazon-bedrock-models-fedramp-high-dod-il-4-5-govcloud/>
- Additional Bedrock models in GovCloud (June 2026): <https://aws.amazon.com/about-aws/whats-new/2026/06/addl-bedrock-model-fedramp-il-5-govcloud/>
- Google Cloud FedRAMP overview (Gemini for Government): <https://docs.cloud.google.com/docs/security/compliance/fedramp-overview>
- Google Security Operations and public sector security support: <https://cloud.google.com/blog/products/identity-security/announcing-expanded-google-cloud-security-support-for-the-public-sector>
- Splunk AI Assistant for SPL FAQ: <https://splunk.com/en_us/products/splunk-ai-assistant-for-spl/faq.html>
- Splunk blog on FedRAMP High for AI Assistant: <https://www.splunk.com/en_us/blog/industries/edge-and-ingest-processors-with-spl2-and-splunk-ai-assistant-achieve-fedramp-high.html>
- Ollama (MIT license, read): <https://github.com/ollama/ollama>
- vLLM (Apache-2.0, read): <https://github.com/vllm-project/vllm>
