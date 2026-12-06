# TRACE: Architecture-Aware AI-Powered Threat and Vulnerability Assessment of Software Codebases

Package name: `trace_tool` (not `trace`, which clashes with the stdlib).
Keep `trace_tool/` as a package; run commands from its **parent** folder.

## The three official objectives

1. Develop a system to extract components, APIs, databases, dependencies, authentication, and data flows from a codebase and generate a token-efficient security representation for LLM-based analysis.
2. Integrate STRIDE and LINDDUN to identify, classify, and prioritize threats, with attack-path and code/architecture evidence mapping to validate findings.
3. Evaluate the system on vulnerable benchmark applications using precision, recall, false-positive rate, token reduction, and comparison with baseline approaches.

(OWASP Top 10 and PASTA were dropped from scope; OWASP categories still appear only as a label on findings.)
Relevant SDGs for slides: SDG 4 Quality Education | SDG 8 Decent Work and Economic Growth | SDG 9 Industry, Innovation and Infrastructure | SDG 16 Peace, Justice and Strong Institutions.

## Status

- Objective 1: DONE (extractor + compact representation).
- Objective 2: DONE (rules, scoring, attack paths, evidence validation, reviewer feedback, optional LLM layer).
- Objective 3: DONE. `python -m trace_tool.evaluation` (`evaluation/`): gold labels (`evaluation/gold/`), precision / recall / F1 / FDR /
  category-level FPR / token reduction / runtime / consistency, baselines (pattern scanner, optional Semgrep, plain LLM on raw code),
  clean-app false-alarm check, results in `evaluation/results/latest.{json,md}` and in the web UI (Evaluation tab).
  Latest (2026-11-14, gold recall / F1): pattern 14/46 0.41, raw-code LLM 2/46 0.07, TRACE rules 31/46 0.66, TRACE+qwen 32/46 0.64,
  TRACE+trace-qwen 35/46 0.69 (LLM rows vary by 1-3 items between runs; the 2026-11-01 trace-qwen run gave 32/46).
- QLoRA fine-tuning: pipeline built in `finetune/` (dataset, teacher labels, gold labels for the 3 test repos, train/merge/export, Kaggle notebook, evaluation). Verified end-to-end on CPU with Qwen2.5-Coder-0.5B; the 7B training run itself must be done on a GPU (Kaggle). See `finetune/README.md`.
- 60 tests pass: `python -m unittest trace_tool.tests.test_trace trace_tool.tests.test_system` (system tests cover pipeline, SARIF, metrics,
  baselines and web security). Security scan: `bandit -r . -x ./tests/fixtures,./finetune/data` -> 0 issues; `pyflakes` clean.
- Fine-tuned model `trace-qwen` is installed in Ollama (trained on Kaggle, merged locally with `finetune/export_local.py`).
- Results on 3 vulnerable repos (rules only + offline OSV): NodeGoat 20 findings, DVNA 17, Vulnerable-Flask-App 17; all validated; token reduction 91.0% / 73.8% / 77.5%; under 1 s each. Gold recall 31/46.

## Setup and usage

```bash
copy trace_tool\.env.example trace_tool\.env  # optional settings; .env is git-ignored. Dev tools: requirements-dev.txt (bandit, pyflakes)
pip install -r trace_tool/requirements.txt     # pinned: tree-sitter 0.25.2, -javascript 0.23.1, -python 0.23.6 (newer wheels are blocked by Windows Smart App Control here)
python -m trace_tool <repo> --out out_dir                         # offline, rules only (<repo> = folder or https Git URL)
python -m trace_tool https://github.com/OWASP/NodeGoat [--ref master]   # remote repo: safe shallow clone into ~/.trace_tool/repos/
python -m trace_tool <repo> --out out_dir --llm ollama [--model qwen2.5-coder:7b]
ANTHROPIC_API_KEY=... python -m trace_tool <repo> --llm claude    # optional
python -m trace_tool.osv --update                                 # one-time: build local OSV db (~/.trace_tool/osv.sqlite)
python -m trace_tool <repo> --osv                                 # dependency CVEs from the local OSV db (offline)
python -m trace_tool.web                                          # local UI for manual testing (http://127.0.0.1:8765, stdlib only)
python -m trace_tool <repo> --feedback feedback.json              # {"T3": {"verdict": "false_positive|confirmed", "comment": "..."}}
python -m trace_tool <repo> --fail-on High                        # CI gate: exit 1 if a High+ finding exists
python -m trace_tool.evaluation [--raw-llm qwen2.5-coder:7b] [--llm-models qwen2.5-coder:7b trace-qwen]   # Objective 3
```

Outputs: `architecture.json`, `architecture.compact.txt`, `threats.json`, `threats.sarif` (SARIF 2.1.0), `report.md` (with Mermaid diagram).
Test repos are cloned into `Desktop/trace_bench/` (sibling of `trace_tool/`): `OWASP/NodeGoat`, `appsecco/dvna`, `we45/Vulnerable-Flask-App` (gold-labelled); clean apps for false-alarm checks: flask-realworld-example-app, microblog, node-express-boilerplate, node-express-mongoose-demo, hackathon-starter; unlabelled vulnerable: vulpy, vulnerable-node, vuln-nodejs-app, dvws-node.
Local LLM: Ollama is installed on the user's machine (`ollama pull qwen2.5-coder:7b` or `llama3.1:8b`). The Claude API is optional.

## Pipeline and files

| File           | Role                                                                                                                                                                                                                                                                                                                |
| -------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `extractor.py` | Tree-sitter parse (comments blanked first so commented-out code never counts), function index, route registration, handler resolution (uses `require()`/`new X()` hints), call graph, taint-lite propagation (assignments, closures, call args), classification into data flows and security signals with file:line |
| `graph.py`     | Builds the architecture graph with IDs; `compact()` writes the token-efficient text; `arch_all_ids()`                                                                                                                                                                                                               |
| `threats.py`   | `SIG_RULES` (signal-driven) + `Engine.arch_rules()` (absence/architecture rules) for STRIDE and LINDDUN; scoring; `attack_paths()`                                                                                                                                                                                  |
| `validate.py`  | Re-reads the repo and re-checks every cited line and every "absence" claim; statuses validated / unverified / rejected; reviewer feedback                                                                                                                                                                           |
| `llm.py`       | Providers none / ollama / claude; adds rationale + fix; may propose threats (must cite real ids, capped at High, stay `unverified`)                                                                                                                                                                                 |
| `osv.py`       | Optional dependency CVE lookup against a local SQLite OSV snapshot; `python -m trace_tool.osv --update` / `--from-zip` builds it (fails soft)                                                                                                                                                                                                                                                                         |
| `pipeline.py`  | The pipeline as one function (`run`, `run_source` for folder-or-URL, `write_outputs`), shared by CLI, web UI and evaluation |
| `gitsrc.py`    | Remote Git input: URL validation (https only, no ext::/file/ssh, no option-like args), shallow clone with core.symlinks=false, no prompts, timeout, size limit, credentials stripped; commit recorded in outputs/SARIF |
| `config.py`    | Loads optional `.env` (stdlib; real env vars win, empty values ignored); called by CLI, web, evaluation entry points |
| `sarif.py`     | SARIF 2.1.0 export (rejected findings left out) |
| `evaluation/`  | Objective 3: `metrics.py` (gold matching, P/R/F1/FDR/FPR, consistency), `baselines.py` (pattern, Semgrep, raw LLM), `__main__.py` (runner + report), `gold/` |
| `report.py`    | Markdown report + Mermaid diagram                                                                                                                                                                                                                                                                                   |
| `web.py`, `web.html` | Local UI: Analyze (summary, graph, attack paths, findings with reviewer Confirm/False-positive, deps, downloads of report/SARIF/JSON), History (saved runs in `~/.trace_tool/runs/`), Evaluation (Objective 3 tables, quick evaluation button); `trace-qwen` shortcut. Hardened: 127.0.0.1 only, Host check (DNS rebinding), Origin check, per-process API token, strict CSP with nonce, body limit, validated run names, no stack traces in responses |
| `__main__.py`  | CLI                                                                                                                                                                                                                                                                                                                 |
| `tests/`       | `test_trace.py` (extractor/rules/validation/LLM/OSV/fine-tune data), `test_system.py` (pipeline, SARIF, metrics, baselines, web security); fixtures `mini_express`, `mini_flask` are deliberately vulnerable (see `tests/fixtures/README.md`) with safe variants |
| `examples/`    | Generated outputs for the 3 repos                                                                                                                                                                                                                                                                                   |

## ID scheme (used everywhere so findings can be validated)

`C` component (file), `D` datastore, `X` external service, `A` auth mechanism, `E` entrypoint (API route), `F` flow, `S` security signal (carries file:line), `P` package, `B` trust boundary, `T` threat finding, `AP` attack path.
The compact text lists ids at line start; the LLM may only cite ids that appear in it.

## Key design decisions (do not undo without reason)

- **Deterministic first, LLM second.** Findings come from explicit rules over the graph; the LLM only enriches or proposes. Results are reproducible and evidence-backed.
- **Severity = impact (1-5) x likelihood (1-5):** >=20 Critical, >=12 High, >=6 Medium, else Low. Likelihood = exposure (public no-auth 5; authenticated 4 if open self-registration exists, else 3; unreachable 1), minus 2 when a dangerous sink is not proven to receive user input. Config-class signals (secrets, weak hash, etc.) use a fixed likelihood. The sensitive-data impact bump applies only to confidentiality-relevant types (`DATA_BUMP`).
- **Controls are judged from source code only** (comments stripped, templates excluded); templates count only for the privacy-notice/erasure checks. Otherwise NodeGoat's tutorial HTML fakes "helmet/CSRF present".
- **Absence findings carry an `absence` evidence record** (flag + regex); the validator rejects them if the control exists.
- Secrets are masked in snippets (`"password" = "***"`).
- Evidence `check` text = first physical line of the node, so the validator can match a single source line. Python route evidence points at the decorator line.
- Repo text is untrusted: the LLM prompt says to ignore instructions inside the architecture.

## Known limitations (state in the report)

- Only JavaScript/Node and Python (Flask/FastAPI decorators). No TypeScript, Django URLconf, or Flask-RESTful classes.
- Routes mounted with `app.use('/prefix', router)` are shown without the prefix.
- Templates (XSS in views), business logic, runtime config and infrastructure (proxy TLS, WAF) are out of scope. Absence findings may be wrong if infrastructure provides the control; IDOR and no-TLS are heuristic candidates.
- Taint tracking is name-based, not full data-flow.
- Token counts use ~4 chars/token (approximation).
- NOT tested live: `--llm claude` (real Ollama is: qwen2.5-coder:7b and trace-qwen run in the evaluation). `--osv` is offline; declared ranges (`^1.2.3`) are checked at their lowest version, no lockfile resolution.
- Sanity check on NodeGoat: ~7 of 10 documented OWASP categories found; missed template XSS, a function-level access check, and vulnerable components (needs `--osv`). This was a manual sanity check, not a formal evaluation.

## Suggested next tasks (in priority order)

1. ~~Objective 3 harness~~ (done): gold-label files per benchmark app (`gold/<repo>.json` from each app's documented vulns, written independently of the tool); a script computing precision, recall, F1, false-discovery rate, severity agreement, consistency across runs, token reduction, runtime. Matching rule: same framework+category and overlapping affected component or evidence file:line.
2. ~~Baselines~~ (done; Semgrep runs only if installed): (a) Semgrep alone, (b) a plain LLM given raw code (token-limited), (c) TRACE rules only, (d) TRACE + LLM. Report a table.
3. ~~False-positive check on clean repos~~ (done; tuned SSRF fixed-host, JWT exp, IDOR ownership checks, registration/session routes, guarded redirects, JS auth middleware with unresolved handlers).
4. **Run and fix the untested paths** (real Ollama, Claude) and measure what the LLM adds (accepted vs rejected proposals).
5. **TypeScript support** (add `tree-sitter-typescript`; Juice Shop, NestJS/Express TS), route prefix composition, Django/Flask-RESTful.
6. Optional: fine-tune a small model (QLoRA) on verified architecture-to-threat pairs; compare with the untuned base.
7. ~~SARIF export~~ (done); re-run on git diffs.

## Working conventions for Claude Code

- Run the 60 tests after every change to `extractor.py`, `graph.py`, `threats.py`, `validate.py`, `web.py`.
- Keep the folder scan-clean: bandit 0 issues (a `# nosec Bxxx` needs a written reason before it), pyflakes clean, no unclosed files (`-W error::ResourceWarning`).
- In shell heredocs on this machine backslashes get mangled: edit files with the Edit/Write tools, not `python - <<EOF` with regexes.
- When changing a rule, add a fixture case (a vulnerable and a safe variant) in `tests/fixtures`.
- After changing the extractor, regenerate `examples/` and compare finding counts on the 3 repos; investigate any new "unverified".
- Never report a rule-engine claim without file:line or an absence record.
- Keep `status` semantics: validated / unverified / rejected. LLM proposals never become `validated` automatically.
