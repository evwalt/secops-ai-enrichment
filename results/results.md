# Detection and triage results

Run date 2026-12-17 UTC. Seed 1075. 20,025 events from 150 staff, with 75 planted positive events.

| Queue | Events | True positives | False positives | False negatives | Precision | Recall |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Rules, all alerts | 91 | 70 | 21 | 5 | 76.92% | 93.33% |
| Rules, P1/P2 | 61 | 50 | 11 | 25 | 81.97% | 66.67% |
| Rules plus enrichment, P1/P2 | 72 | 61 | 11 | 14 | 84.72% | 81.33% |

- True cases among the first 25 alerts: 21 with rules, 22 with enrichment.
- Enrichment sources: cli: 91. Alerts without an enrichment attempt: 0.
- Fallbacks: 0/91 (0.00%).
- Injected alerts retaining rule priority: 6/6. Rejections: none.
- Estimated analyst time saved: 182 minutes, assuming 5 minutes per unassisted alert and 3 minutes per alert with an accepted recommendation. No reduction is assigned to fallback-only or unenriched events.

The unit of measurement is a distinct audit event. Queue recall uses all planted positives as the denominator. Ordering uses priority followed by event ID. Enrichment changes queue placement, while the rules determine which events are detected.
