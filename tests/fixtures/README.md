# Test fixtures: deliberately vulnerable code

`mini_express/` and `mini_flask/` are **intentionally insecure** sample apps (SQL injection, eval, hard-coded secrets,
open redirect, SSRF, ...) with a safe variant next to each bug, so the unit tests can prove TRACE flags the vulnerable
line and not the safe one. The secrets are dummy strings (`hunter2...`).

They are test input only: nothing imports, installs or runs them (no `node_modules`, no server is started), and the
security scans of this project exclude this folder (`bandit -r . -x ./tests/fixtures,./finetune/data`).
Do not copy code from here into a real application.
