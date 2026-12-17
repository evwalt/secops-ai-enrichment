# Hand-written replay fixtures

`benchmark.json` contains synthetic model-shaped responses keyed by evidence
conditions. It exercises accepted recommendations, a compromised response that
tries to downgrade a high-severity case to P4, and an invalid confidence value.
These responses were written by hand. Live CLI responses, when collected,
belong in `data/recorded/` and use a prompt digest as the lookup key.
