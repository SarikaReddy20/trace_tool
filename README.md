# TRACE: Architecture-Aware AI-Powered Threat and Vulnerability Assessment of Software Codebases

TRACE reads a JavaScript/Node or Python (Flask/FastAPI) codebase, builds a security model of its architecture, finds
STRIDE (security) and LINDDUN (privacy) threats with code evidence, validates every claim against the source, and can
ask a local LLM (including a QLoRA fine-tuned model) for extra threats and explanations.

| Objective | What delivers it | Status |
|---|---|---|
| 1. Extract components, APIs, databases, dependencies, authentication and data flows; token-efficient representation for LLMs | `extractor.py`, `graph.py` (compact text, 74-91% fewer tokens than the source on the benchmarks) | done |
| 2. STRIDE + LINDDUN threats, classified and prioritised, with attack paths and code/architecture evidence that is validated | `threats.py`, `validate.py`, `llm.py`, `report.py`, `sarif.py` | done |
| 3. Evaluation on vulnerable benchmark apps: precision, recall, false-positive rate, token reduction, comparison with baselines | `evaluation/` (`python -m trace_tool.evaluation`), Evaluation tab in the UI | done |
| AI part: local LLM layer and a QLoRA fine-tuned Qwen2.5-Coder-7B (`trace-qwen`) | `llm.py`, `finetune/` | done |

## Install and run

Run every command from the folder that **contains** `trace_tool/` (here: the Desktop).

```bash
pip install -r trace_tool/requirements.txt                       # tree-sitter (pinned); everything else is the standard library
copy trace_tool\.env.example trace_tool\.env                     # optional settings (API key, Ollama host, timeouts); .env is git-ignored
python -m trace_tool.osv --update                                # one-time: local OSV vulnerability database (~/.trace_tool/osv.sqlite)

python -m trace_tool.web                                         # web UI: http://127.0.0.1:8765  (Analyze / History / Evaluation)

python -m trace_tool <repo> --out out_dir --osv                  # rules only, fully offline (<repo> = local folder or https Git URL)
python -m trace_tool https://github.com/OWASP/NodeGoat --out out_dir --osv              # remote Git repository (shallow clone)
python -m trace_tool https://github.com/OWASP/NodeGoat/tree/master --out out_dir         # a branch via /tree/<ref> ...
python -m trace_tool https://github.com/OWASP/NodeGoat --ref master --out out_dir        # ... or via --ref
python -m trace_tool <repo> --out out_dir --osv --llm ollama --model trace-qwen       # + fine-tuned local model
python -m trace_tool <repo> --out out_dir --llm ollama --model qwen2.5-coder:7b       # + base local model
ANTHROPIC_API_KEY=... python -m trace_tool <repo> --llm claude   # optional cloud model
python -m trace_tool <repo> --feedback feedback.json             # reviewer verdicts: {"T3": {"verdict": "confirmed|false_positive", "comment": "..."}}
python -m trace_tool <repo> --fail-on High                       # CI gate: exit code 1 if a High or Critical finding remains

python -m trace_tool.evaluation                                  # Objective 3, fast: pattern baseline vs TRACE rules (~1 min)
python -m trace_tool.evaluation --raw-llm qwen2.5-coder:7b --llm-models qwen2.5-coder:7b trace-qwen   # + LLM approaches (~1 h on CPU)

python -m unittest trace_tool.tests.test_trace trace_tool.tests.test_system           # 60 tests
```

Outputs per run: `architecture.json` (full graph), `architecture.compact.txt` (LLM context), `threats.json`,
`threats.sarif` (SARIF 2.1.0 for GitHub code scanning / IDEs), `report.md` (with a Mermaid architecture diagram).
The web UI stores each run in `~/.trace_tool/runs/<name>/` with the same files plus `run.json` and `feedback.json`.

**Git repositories.** Anywhere a folder is accepted (CLI, web UI, `pipeline.run_source`) an `https://` Git URL works too
(GitHub, GitLab, Bitbucket, self-hosted; `/tree/<branch>` links and `--ref` select a branch or tag). TRACE shallow-clones it
into `~/.trace_tool/repos/<hash>/<name>/` (fresh on every analysis) and records the URL, branch and commit in `threats.json`,
`report.md` and SARIF (`versionControlProvenance`), so a result always points at the exact commit analysed. Private
repositories work through your normal Git credential helper; TRACE never prompts and never stores credentials.

## How it works

```
repo ─► extractor ─► architecture graph ─► compact text ─► rules (STRIDE + LINDDUN) ─► LLM (optional) ─► validator ─► attack paths ─► report / SARIF / UI
        Tree-sitter    ids C D X A E F S P B   ~4 chars/token      severity = impact × likelihood   proposals must      re-reads the source:
        taint-lite                                                  evidence = file:line or         cite real ids       validated / unverified / rejected
                                                                    an "absence" record             (capped at High)
```

1. **Extract** (`extractor.py`): Tree-sitter parse with comments blanked; function index; routes (Express calls, Flask/FastAPI
   decorators); handler resolution; call graph; name-based taint tracking of request input through assignments, closures and
   call arguments; security signals (SQL/NoSQL injection, eval, command execution, deserialisation, path traversal, SSRF,
   open redirect, secrets, weak hashing/JWT/cookies, ...) with file:line; databases, external services, auth mechanisms, packages.
2. **Graph** (`graph.py`): ids C component, D datastore, X external service, A auth, E entrypoint, F flow, S signal, P package,
   B trust boundary. `compact()` writes one line per element: the only context an LLM sees.
3. **Rules** (`threats.py`): signal rules and architecture/absence rules (no authentication on state-changing routes, no CSRF, no
   rate limiting, IDOR candidates, missing TLS/headers/audit log, privacy notice/erasure, data sharing...). Severity =
   impact (1-5) × likelihood (1-5); likelihood comes from exposure (public, login-only, open sign-up, unreachable) and from
   whether user input provably reaches the sink.
4. **LLM** (`llm.py`, optional): adds a why/fix note per finding and may propose up to 5 extra threats. A proposal is accepted
   only with a valid STRIDE/LINDDUN category and ids that exist in the compact text; it is capped at High and never `validated`.
   The prompt marks repository text as untrusted (prompt-injection guard).
5. **Validate** (`validate.py`): re-reads the repository; each cited line must still contain the cited code; each absence claim
   is re-checked and the finding is `rejected` if the control exists. Reviewer feedback adds confirmed / false-positive verdicts.
6. **Attack paths** (`threats.py`): entrypoint → component → sink/datastore chains, ranked by severity, with what the attacker needs.

## Evaluation (Objective 3)

`python -m trace_tool.evaluation` writes `evaluation/results/latest.md` and `latest.json` (also shown in the UI).

- **Benchmarks with gold labels** (`evaluation/gold/`, written from each app's documentation, not from TRACE output):
  NodeGoat (17 documented vulnerabilities), DVNA (15), Vulnerable-Flask-App (14).
- **Approaches compared**: `pattern` (Semgrep-style line patterns, no architecture), `semgrep` (if installed),
  `raw-llm:<model>` (the same LLM given raw source code instead of TRACE's compact text), `trace` (rules), `trace+llm:<model>`.
- **Metrics**: precision, recall, F1, false-discovery rate, category-level false-positive rate, LLM input tokens and token
  reduction, runtime, consistency between repeated runs. Five apps not known to be vulnerable measure false alarms; four
  vulnerable apps without gold labels check generalisation.

### Results (measured on this PC, CPU only, 2026-11-14)

Micro-averaged over NodeGoat, DVNA and Vulnerable-Flask-App (46 documented vulnerabilities):

| Approach | Findings | Precision | Recall (gold found) | F1 | LLM input tokens | Runtime, 3 apps |
|---|---|---|---|---|---|---|
| Pattern scanner (Semgrep-style baseline) | 23 | 0.609 | 0.304 (14/46) | 0.406 | - | 0.1 s |
| qwen2.5-coder:7b on raw source (LLM baseline) | 16 | 0.125 | 0.043 (2/46) | 0.065 | 13201 | 34 min |
| TRACE rules | 54 | 0.648 | 0.674 (31/46) | 0.661 | 3251 | 1.4 s |
| TRACE + qwen2.5-coder:7b | 69 | 0.594 | 0.696 (32/46) | 0.641 | 3251 | 15 min |
| **TRACE + trace-qwen (fine-tuned)** | 65 | 0.631 | 0.761 (35/46) | 0.69 | 3251 | 14 min |

- **TRACE + the fine-tuned model finds the most documented vulnerabilities: 35/46 (76%)**, against 32/46 with the base model,
  31/46 with rules only, 14/46 for the pattern scanner and 2/46 for the same LLM reading raw code. It also has the best F1 (0.69).
  Per app: NodeGoat 14/17, Vulnerable-Flask-App 10/14, DVNA 11/15.
- **The architecture representation is what makes the LLM useful.** Given raw source, qwen2.5-coder:7b found 2/46: NodeGoat's
  source did not fit its context (15 of 21 files left out of a 5,000-token budget) and it returned no usable threats; on DVNA 14
  of its 15 threats had invalid categories. Given TRACE's compact text (3,251 tokens for all three apps, 81% smaller than the
  source) the same model produced only valid, id-checked proposals.
- **All LLM proposals stay `unverified`** for human review; every rule finding was `validated` against the source, and TRACE
  rules give identical results on repeated runs (consistency 1.0).
- **False alarms**: on 5 apps not known to be vulnerable TRACE reports 50 findings (13 High/Critical), mostly absence
  candidates (no TLS, no rate limiting on login) that a proxy may provide; the pattern scanner reports 15 but misses most real
  vulnerabilities. The category-level FPR of TRACE (0.47) is high because the gold lists contain security bugs only: TRACE's
  privacy (LINDDUN) and missing-control findings fall in categories no gold item uses.
- LLM rows vary a little between runs even at temperature 0 (CPU inference is not bit-exact): the fine-tuning evaluation of
  2026-11-01 measured TRACE + trace-qwen at 32/46, this run 35/46; base-model runs gave 32/46 both times. Rules-only rows are
  identical on every run. Differences of 1-3 items on 46 should be reported as such, not as a large effect.
- Semgrep was not installed on this PC, so that baseline was skipped (it runs automatically when `semgrep` is on PATH).

Full tables: [evaluation/results/latest.md](evaluation/results/latest.md) (also in the UI, Evaluation tab).

## Security of this project

- `bandit -r . -x ./tests/fixtures,./finetune/data`: **0 issues**. Every suppression (`# nosec`) carries a written reason (e.g.
  SQL text inside the synthetic-app generator's templates, detection regexes that contain the word "password").
- Secrets: settings such as `ANTHROPIC_API_KEY` go in `.env` (template `.env.example`), which `.gitignore` excludes; real
  environment variables override it. `requirements-dev.txt` pins the scanners.
- `pyflakes`: clean. Tests run with `-W error::ResourceWarning` (no leaked files or sockets).
- Dependencies are pinned and checked against the local OSV database: no known advisories.
- Web UI: binds to 127.0.0.1; rejects foreign `Host` headers (DNS rebinding) and cross-origin requests; every API call needs a
  per-process token embedded in the page; strict Content-Security-Policy with a per-response script nonce, `nosniff`,
  `frame-ancestors 'none'`; request bodies limited to 64 KB; saved runs are addressed by validated names that cannot leave the
  runs folder; downloads only from an allow-list of file names; repository content is rendered with `textContent`, never HTML;
  errors are logged on the console, not returned with stack traces.
- Git input (`gitsrc.py`): https only (ssh, `git://`, `file://` and the command-running `ext::` transport are refused, as is
  anything that starts with `-`); branch names validated; `--depth 1 --single-branch --no-tags`, no submodules,
  `protocol.allow=never` except https; `core.symlinks=false` so a repository cannot use symlinks to make TRACE read files outside
  it (tested with a malicious symlink); no prompts, 10-minute timeout, 1 GB size limit; credentials in the URL are stripped
  before anything is saved; cloning never executes repository code.
- Report: repository-derived text is sanitised before it goes into Mermaid labels and Markdown tables.
- LLM: only `http(s)` Ollama hosts; LLM output is treated as data (ids and categories validated, never executed).
- Fine-tuning: Hugging Face downloads pinned to a commit; notebook dependency floors raised to versions without advisories;
  zip extraction refuses paths outside the target folder; external tools are called by absolute path with argument lists.
- `tests/fixtures/` contains **deliberately vulnerable** sample code used as test input only (never run); see its README.

## Limitations (state them in the report)

- JavaScript/Node and Python (Flask/FastAPI decorators) only; no TypeScript, Django URLconf or Flask-RESTful classes.
- Routes mounted with `app.use('/prefix', router)` are shown without the prefix.
- Templates (XSS in views), business logic, runtime configuration and infrastructure (proxy TLS, WAF) are out of scope;
  absence findings can be wrong when infrastructure provides the control; IDOR and no-TLS findings are candidates.
- Taint tracking is name-based, not full data-flow. Token counts use ~4 characters per token.
- Gold labels list documented vulnerabilities only, so precision is a lower bound and privacy (LINDDUN) findings cannot match.
- `--osv` checks declared versions (ranges at their lowest version), no lockfile resolution.
- The Claude provider is implemented but was not run against the live API.

## Layout

| Path | Role |
|---|---|
| `extractor.py`, `graph.py`, `threats.py`, `validate.py`, `llm.py`, `osv.py`, `report.py`, `sarif.py` | analysis engine |
| `pipeline.py`, `__main__.py`, `gitsrc.py` | pipeline function, CLI, safe Git cloning of remote repositories |
| `web.py`, `web.html` | local web UI |
| `evaluation/` | Objective 3: metrics, baselines, gold labels, results |
| `finetune/` | QLoRA dataset, Kaggle notebook/kit, training, merge/export to Ollama, model evaluation ([finetune/README.md](finetune/README.md)) |
| `tests/` | unit, system and security tests; deliberately vulnerable fixtures |
| `examples/` | outputs for NodeGoat, DVNA, Vulnerable-Flask-App |
