# TRACE fine-tuning evaluation

## Benchmarks (hand-written gold labels)

| Repo | Gold | Rules only | Rules + qwen2.5-coder:7b |
|---|---|---|---|
| NodeGoat | 17 | 14 | 14 (+0; accepted 0/0, gold-precision None) |
| dvna | 15 | 8 | 8 (+0; accepted 0/0, gold-precision None) |
| Vulnerable-Flask-App | 14 | 9 | 9 (+0; accepted 5/5, gold-precision 0.6) |

Missed by rules: NodeGoat: G3, G5, G8; dvna: G3, G4, G7, G9, G10, G13, G15; Vulnerable-Flask-App: G2, G4, G6, G10, G11

## Synthetic test split (teacher labels)

| Model | Examples | JSON valid | Proposed | Valid ids | Precision | Recall | F1 | Avg s/example |
|---|---|---|---|---|---|---|---|---|
| qwen2.5-coder:7b | 20 | 20 | 100 | 59 | 0.22 | 0.206 | 0.213 | 217.1 |
