# TRACE fine-tuning evaluation

## Benchmarks (hand-written gold labels)

| Repo | Gold | Rules only | Rules + qwen2.5-coder:7b | Rules + trace-qwen |
|---|---|---|---|---|
| NodeGoat | 17 | 14 | 14 (+0; accepted 5/5, gold-precision 0.6) | 14 (+0; accepted 5/5, gold-precision 0.6) |
| dvna | 15 | 8 | 9 (+1; accepted 5/5, gold-precision 0.2) | 8 (+0; accepted 2/5, gold-precision 0.0) |
| Vulnerable-Flask-App | 14 | 9 | 9 (+0; accepted 5/5, gold-precision 0.4) | 9 (+0; accepted 0/5, gold-precision None) |

Missed by rules: NodeGoat: G3, G5, G8; dvna: G3, G4, G7, G9, G10, G13, G15; Vulnerable-Flask-App: G2, G4, G6, G10, G11

## Synthetic test split (teacher labels)

| Model | Examples | JSON valid | Proposed | Valid ids | Precision | Recall | F1 | Avg s/example |
|---|---|---|---|---|---|---|---|---|
| qwen2.5-coder:7b | 5 | 5 | 25 | 20 | 0.25 | 0.312 | 0.278 | 208.6 |
| trace-qwen | 5 | 5 | 25 | 5 | 0.4 | 0.125 | 0.19 | 166.4 |
