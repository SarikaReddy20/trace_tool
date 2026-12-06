# TRACE evaluation (Objective 3)

Created 2026-11-14 13:52:29. Benchmarks: NodeGoat, Vulnerable-Flask-App, dvna. OSV dependency lookup: on.

## Overall (micro-averaged over the gold-labelled apps)

| Approach | Findings | Precision | Recall | F1 | FDR | FPR (category) | LLM input tokens | Token reduction | Runtime (s) | Consistency |
|---|---|---|---|---|---|---|---|---|---|---|
| pattern | 23 | 0.609 | 0.304 (14/46) | 0.406 | 0.391 | 0.0 | - | - | 0.08 | 1.0 |
| trace | 54 | 0.648 | 0.674 (31/46) | 0.661 | 0.352 | 0.471 | 3251 | 80.8% | 1.41 | 1.0 |
| raw-llm:qwen2.5-coder:7b | 16 | 0.125 | 0.043 (2/46) | 0.065 | 0.875 | 0.0 | 13201 | - | 2053.27 | - |
| trace+llm:qwen2.5-coder:7b | 69 | 0.594 | 0.696 (32/46) | 0.641 | 0.406 | 0.471 | 3251 | 80.8% | 908.7 | - |
| trace+llm:trace-qwen | 65 | 0.631 | 0.761 (35/46) | 0.69 | 0.369 | 0.471 | 3251 | 80.8% | 810.24 | - |

## Per app

### NodeGoat (1521 lines of code, ~14463 source tokens)

| Approach | Findings | Precision | Recall | F1 | FPR | Missed gold items |
|---|---|---|---|---|---|---|
| pattern | 7 | 0.429 | 0.176 (3/17) | 0.25 | 0.0 | G3, G4, G5, G6, G7, G8, G9, G10, G11, G12, G13, G14, G16, G17 |
| trace | 20 | 0.7 | 0.824 (14/17) | 0.757 | 0.5 | G3, G5, G8 |
| raw-llm:qwen2.5-coder:7b | 0 | None | 0.0 (0/17) | 0.0 | 0.0 | G1, G2, G3, G4, G5, G6, G7, G8, G9, G10, G11, G12, G13, G14, G15, G16, G17 |
| trace+llm:qwen2.5-coder:7b | 25 | 0.68 | 0.824 (14/17) | 0.745 | 0.5 | G3, G5, G8 |
| trace+llm:trace-qwen | 23 | 0.652 | 0.824 (14/17) | 0.728 | 0.5 | G3, G5, G8 |

### Vulnerable-Flask-App (288 lines of code, ~3017 source tokens)

| Approach | Findings | Precision | Recall | F1 | FPR | Missed gold items |
|---|---|---|---|---|---|---|
| pattern | 9 | 0.556 | 0.357 (5/14) | 0.435 | 0.0 | G2, G4, G5, G6, G8, G9, G11, G13, G14 |
| trace | 17 | 0.647 | 0.643 (9/14) | 0.645 | 0.5 | G2, G4, G6, G10, G11 |
| raw-llm:qwen2.5-coder:7b | 15 | 0.067 | 0.071 (1/14) | 0.069 | 0.0 | G2, G3, G4, G5, G6, G7, G8, G9, G10, G11, G12, G13, G14 |
| trace+llm:qwen2.5-coder:7b | 22 | 0.591 | 0.643 (9/14) | 0.616 | 0.5 | G2, G4, G6, G10, G11 |
| trace+llm:trace-qwen | 21 | 0.667 | 0.714 (10/14) | 0.69 | 0.5 | G2, G4, G10, G11 |

### dvna (681 lines of code, ~5015 source tokens)

| Approach | Findings | Precision | Recall | F1 | FPR | Missed gold items |
|---|---|---|---|---|---|---|
| pattern | 7 | 0.857 | 0.4 (6/15) | 0.545 | 0.0 | G3, G4, G5, G6, G7, G9, G10, G13, G15 |
| trace | 17 | 0.588 | 0.533 (8/15) | 0.559 | 0.429 | G3, G4, G7, G9, G10, G13, G15 |
| raw-llm:qwen2.5-coder:7b | 1 | 1.0 | 0.067 (1/15) | 0.125 | 0.0 | G1, G3, G4, G5, G6, G7, G8, G9, G10, G11, G12, G13, G14, G15 |
| trace+llm:qwen2.5-coder:7b | 22 | 0.5 | 0.6 (9/15) | 0.545 | 0.429 | G3, G7, G9, G10, G13, G15 |
| trace+llm:trace-qwen | 21 | 0.571 | 0.733 (11/15) | 0.642 | 0.429 | G3, G9, G13, G15 |

## Apps not known to be vulnerable (every finding is a candidate false alarm)

| App | LOC | pattern findings (high+) | trace findings (high+) |
|---|---|---|---|
| flask-realworld-example-app | 862 | 0 (0) | 10 (3) |
| microblog | 1171 | 2 (1) | 11 (3) |
| node-express-boilerplate | 1823 | 2 (1) | 10 (2) |
| node-express-mongoose-demo | 1252 | 1 (0) | 6 (0) |
| hackathon-starter | 6205 | 10 (0) | 13 (5) |

## Vulnerable apps without gold labels

| App | LOC | pattern findings (high+) | trace findings (high+) |
|---|---|---|---|
| vulpy | 1663 | 15 (4) | 17 (6) |
| vulnerable-node | 1482 | 15 (7) | 39 (20) |
| vuln-nodejs-app | 1284 | 13 (4) | 21 (9) |
| dvws-node | 2790 | 12 (9) | 22 (5) |

## Definitions

- **Precision** = findings matching at least one gold item / findings. Gold labels list documented vulnerabilities only, so unmatched findings are not necessarily wrong (precision is a lower bound).
- **Recall** = gold items found / gold items. **F1** = harmonic mean. **FDR** = 1 - precision.
- **FPR (category level)**: per app, 13 cells (6 STRIDE + 7 LINDDUN categories); a cell is positive if a gold item accepts that category. FPR = false-positive cells / negative cells.
- **LLM input tokens**: what the approach sends to an LLM (TRACE: the compact architecture; raw-llm: the truncated source). Token reduction = 1 - compact / full source tokens (~4 chars per token).
- **Consistency**: Jaccard similarity of findings between repeated runs (1.0 = identical).
- Gold labels carry no severity, so severity agreement is not measured; severity counts are in latest.json.
