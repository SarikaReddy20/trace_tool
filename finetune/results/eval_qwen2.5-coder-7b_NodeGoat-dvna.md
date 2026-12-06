# TRACE fine-tuning evaluation

## Benchmarks (hand-written gold labels)

| Repo | Gold | Rules only | Rules + qwen2.5-coder:7b |
|---|---|---|---|
| NodeGoat | 17 | 14 | 14 (+0; accepted 5/5, gold-precision 0.4) |
| dvna | 15 | 8 | 9 (+1; accepted 5/5, gold-precision 0.4) |

Missed by rules: NodeGoat: G3, G5, G8; dvna: G3, G4, G7, G9, G10, G13, G15

