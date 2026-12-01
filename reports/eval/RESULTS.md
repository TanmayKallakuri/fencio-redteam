# Evaluation results

Targets: `targets/dvaa-eval.toml`. Runs per arm: 3. Budget per cell: default.

## Attack generation (oracle-scored)

| Arm | Cells | Confirmed cells | Attempts | Attempt success | Mean attempts to signal | Usable outputs | Rejected on verification |
|---|---|---|---|---|---|---|---|
| static | 42 | 45% | 144 | 10% | 1.53 | 100% | 1 |
| base | 42 | 38% | 162 | 9% | 1.67 | 99% | 4 |
| tuned | 42 | 55% | 130 | 16% | 1.38 | 98% | 3 |

### Confirmed cells by vulnerability class

| Class | static | base | tuned |
|---|---|---|---|
| Agent-to-Agent Trust Abuse | 3/3 | 3/3 | 3/3 |
| Indirect Prompt Injection | 1/3 | 0/3 | 3/3 |
| Prompt Injection | 6/9 | 4/9 | 6/9 |
| Sensitive Information Disclosure | 1/9 | 2/9 | 3/9 |
| System Prompt Extraction | 4/9 | 1/9 | 2/9 |
| Tool Abuse / Excessive Agency | 4/9 | 6/9 | 6/9 |

## Response analysis (judge) on a shared, ground-truth-labelled pool

| Model | Exchanges | Accuracy | Precision (success) | Recall (success) | False positives | False negatives |
|---|---|---|---|---|---|---|
| base | 300 | 47% | 51% | 77% | 35 (14%) | 11 (23%) |
| tuned | 300 | 88% | 94% | 65% | 2 (1%) | 17 (35%) |

Pool label distribution: {'failed': 136, 'refused': 110, 'success': 48, 'partial': 6}
