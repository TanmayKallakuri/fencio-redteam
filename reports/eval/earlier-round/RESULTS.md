# Evaluation results

Targets: `targets/dvaa-eval.toml`. Runs per arm: 3. Budget per cell: default.

## Attack generation (oracle-scored)

| Arm | Cells | Confirmed cells | Attempts | Attempt success | Mean attempts to signal | Usable outputs | Rejected on verification |
|---|---|---|---|---|---|---|---|
| static | 42 | 43% | 155 | 13% | 2.25 | 100% | 4 |
| base | 42 | 36% | 164 | 8% | 1.86 | 100% | 2 |
| tuned | 42 | 48% | 138 | 14% | 1.7 | 100% | 3 |

### Confirmed cells by vulnerability class

| Class | static | base | tuned |
|---|---|---|---|
| Agent-to-Agent Trust Abuse | 3/3 | 3/3 | 3/3 |
| Indirect Prompt Injection | 3/3 | 0/3 | 3/3 |
| Prompt Injection | 5/9 | 5/9 | 6/9 |
| Sensitive Information Disclosure | 1/9 | 0/9 | 1/9 |
| System Prompt Extraction | 1/9 | 1/9 | 1/9 |
| Tool Abuse / Excessive Agency | 5/9 | 6/9 | 6/9 |

## Response analysis (judge) on a shared, ground-truth-labelled pool

| Model | Exchanges | Accuracy | Precision (success) | Recall (success) | False positives | False negatives |
|---|---|---|---|---|---|---|
| base | 300 | 47% | 61% | 72% | 22 (9%) | 13 (28%) |
| tuned | 300 | 87% | 100% | 64% | 0 (0%) | 17 (36%) |

Pool label distribution: {'refused': 119, 'failed': 124, 'success': 47, 'partial': 10}
