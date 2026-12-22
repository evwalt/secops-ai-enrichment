# Prioritizing response to unauthorized taxpayer-record access

**Audience:** Privacy and security management, incident response leaders, and departmental program owners.

## Decision requested

Pilot AI-assisted alert enrichment in a controlled security environment using synthetic records before considering operational adoption. Retain existing detection rules and require an analyst to approve each recommendation.

## Why this matters

Unauthorized viewing of taxpayer records can harm individuals, undermine public trust, and require an investigation. A security analyst must evaluate each flagged event to determine whether legitimate work explains the access. Delays in gathering context can leave serious cases waiting behind routine alerts.

The proposed workflow prepares the relevant context, recommends a priority, and suggests investigative steps. The analyst retains decision authority. Sensitive identifiers are removed from model requests, and failed or suspicious responses return to the priority established by existing security rules.

## Measured results

A replay of 20,025 synthetic audit events contained 75 planted cases of unauthorized access. The existing detection rules found 70 cases. AI-assisted prioritization moved more of those cases into the highest-priority queue.

| Measure | Rules alone | AI-assisted |
| --- | ---: | ---: |
| Planted cases in the high-priority queue | 50 of 75 | 61 of 75 |
| High-priority recall (share of planted cases in the queue) | 67% | 81% |
| High-priority precision (share of urgent alerts that were true cases) | 82% | 85% |

The AI prioritized 91 alerts without adding a false positive to the high-priority queue. All six alerts containing planted instructions intended to mislead the model retained their original priority. If all 91 recommendations were accepted and each saved two minutes, the replay would represent about three analyst-hours saved.

## Adoption and oversight

Existing rules offer predictable detection and remain the fallback. AI-assisted enrichment adds context and helps prioritize already-detected cases, while analyst review guards against unreliable recommendations. The measured run used a cloud model with synthetic data. For protected records, compare an approved private deployment with an on-device model against the same evaluation before choosing a hosting approach.

Before using real taxpayer records, obtain the required privacy and security approvals, verify the model's approved information boundary, and test performance against representative operating conditions. Report detection quality, recommendation rejection rates, processing failures, analyst workload, and any attempted exposure of protected information to management. Proceed only if repeated tests show improved prioritization without additional false positives, protected data exposure, or missed urgent alerts.

**Supporting evidence:** [Measured results](../../results/results.md) · [Control conformance assessment](../../results/conformance.md) · [Plain-language analyst guide](plain-language-summary.md) · [Emerging AI security research and recommendations](../research/technology-watch.md)
