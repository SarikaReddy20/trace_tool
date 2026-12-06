"""Local web UI (stdlib only, offline). Runs the same pipeline as the CLI and adds run history, reviewer feedback,
downloads (report.md / threats.sarif / JSON) and the Objective 3 evaluation view.
    python -m trace_tool.web            # then open the printed http://127.0.0.1:8765 URL

Security: binds to 127.0.0.1 only; rejects requests whose Host is not this server (DNS rebinding) and cross-origin POSTs;
every API call must carry the per-process token embedded in the page (so other websites cannot drive the analyzer);
saved runs are addressed by validated names that cannot escape the runs folder; strict CSP with a per-response nonce;
request bodies are size-limited; errors are logged on the console, not returned with stack traces."""
import argparse, json, os, re, secrets, threading, time, traceback, urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit, parse_qs
from . import pipeline
from .report import write_report
from .sarif import to_sarif
from .validate import apply_feedback, VERDICTS
from .gitsrc import GitError, is_git_url, parse as parse_git

HERE = os.path.dirname(os.path.abspath(__file__))
RUNS = os.path.join(os.path.expanduser("~"), ".trace_tool", "runs")
EVAL = os.path.join(HERE, "evaluation", "results")
TOKEN = secrets.token_urlsafe(32)
MAX_BODY = 64 * 1024
RUN_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,150}$")
FILES = {"report.md": "text/markdown", "threats.sarif": "application/sarif+json", "threats.json": "application/json",
         "architecture.json": "application/json", "architecture.compact.txt": "text/plain"}
LOCK = threading.Lock()   # tree-sitter parsers are shared module state: one analysis at a time

class HttpError(Exception):
    def __init__(self, code, msg): super().__init__(msg); self.code = code

# ----------------------------------------------------------------------------- data helpers
def suggested_repos():
    out = []
    for base in (os.path.join(HERE, "tests", "fixtures"), os.path.join(os.path.dirname(HERE), "trace_bench")):
        if os.path.isdir(base): out += [os.path.join(base, d) for d in sorted(os.listdir(base)) if os.path.isdir(os.path.join(base, d))]
    return out

def ollama_models():
    """Installed Ollama models (fails soft: empty list if Ollama is not running)."""
    host = os.environ.get("OLLAMA_HOST", "http://localhost:11434").rstrip("/")
    if not re.match(r"^https?://", host): return []
    try:
        with urllib.request.urlopen(host + "/api/tags", timeout=3) as r: return sorted(m["name"] for m in json.load(r).get("models", []))  # http(s) only  # nosec B310
    except Exception: return []

def run_dir(name):
    """Resolves a saved run by name; refuses anything that is not a plain folder name directly under RUNS."""
    if not isinstance(name, str) or not RUN_NAME.match(name) or ".." in name: raise HttpError(400, "invalid run name")
    root = os.path.realpath(RUNS); d = os.path.realpath(os.path.join(root, name))
    if os.path.dirname(d) != root or not os.path.isdir(d): raise HttpError(404, "run not found")
    return d

def read_json(path):
    with open(path, encoding="utf8") as f: return json.load(f)

def load_run(name):
    d = run_dir(name)
    with open(os.path.join(d, "architecture.compact.txt"), encoding="utf8") as f: ctext = f.read()
    meta = read_json(os.path.join(d, "run.json")) if os.path.isfile(os.path.join(d, "run.json")) else {}
    return {"name": name, "out": d, "meta": meta, "arch": read_json(os.path.join(d, "architecture.json")), "threats": read_json(os.path.join(d, "threats.json")), "compact": ctext}

def list_runs(limit=200):
    if not os.path.isdir(RUNS): return []
    out = []
    for name in os.listdir(RUNS):
        d = os.path.join(RUNS, name); tj = os.path.join(d, "threats.json")
        if not (RUN_NAME.match(name) and os.path.isfile(tj)): continue
        try:
            meta = read_json(os.path.join(d, "run.json")) if os.path.isfile(os.path.join(d, "run.json")) else {}
            T = read_json(tj); live = [t for t in T["findings"] if t.get("status") != "rejected"]
            out.append({"name": name, "repo": meta.get("repo", name), "created": meta.get("created") or time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(os.path.getmtime(tj))),
                        "llm": T.get("llm", {}).get("model") if T.get("llm", {}).get("provider") != "none" else None, "findings": len(live),
                        "by_severity": {s: sum(1 for t in live if t["severity"] == s) for s in pipeline.ORDER},
                        "reviewed": (T.get("feedback") or {}).get("reviewed", 0)})
        except (OSError, ValueError, KeyError, TypeError): continue  # half-written or foreign folder: not listed  # nosec B112
    return sorted(out, key=lambda r: r["created"], reverse=True)[:limit]

def analyze(req):
    src = str(req.get("repo", "")).strip().strip('"'); ref = str(req.get("ref") or "").strip() or None
    is_url = is_git_url(src)
    repo = src if is_url else os.path.abspath(src)
    if not is_url and not os.path.isdir(repo): raise HttpError(400, f"not a folder or an https Git URL: {repo}")
    if ref and not is_url: raise HttpError(400, "a branch/tag only applies to Git URLs")
    llm = req.get("llm") or "none"
    if llm not in ("none", "ollama", "claude"): raise HttpError(400, "llm must be none, ollama or claude")
    model = str(req.get("model") or "").strip() or None
    if model and not re.match(r"^[\w.:/-]{1,100}$", model): raise HttpError(400, "invalid model name")
    try:
        if is_url: parse_git(src, ref)   # validate before taking the lock
        with LOCK: res = pipeline.run_source(repo, ref, llm=llm, model=model, osv=bool(req.get("osv")))
    except GitError as e: raise HttpError(400, str(e))
    shown = res["source"].get("url") or repo   # credentials stripped for URLs
    safe = re.sub(r"[^A-Za-z0-9_.-]", "_", res["arch"]["repo"] or "repo").lstrip(".")[:60] or "repo"
    name = f"{safe}_{time.strftime('%Y%m%d-%H%M%S')}_{secrets.token_hex(2)}"; out = os.path.join(RUNS, name)
    pipeline.write_outputs(res, out)
    meta = {"repo": shown, "created": time.strftime("%Y-%m-%d %H:%M:%S"), "llm": llm, "model": res["llm"].get("model"), "osv": bool(req.get("osv")),
            "source": res["source"]}
    with open(os.path.join(out, "run.json"), "w", encoding="utf8") as f: json.dump(meta, f, indent=1)
    return {**load_run(name), "log": pipeline.summary_line(res)}

def feedback(req):
    d = run_dir(req.get("name")); fid, verdict = str(req.get("id", "")), req.get("verdict")
    if not re.match(r"^T\d{1,5}$", fid): raise HttpError(400, "invalid finding id")
    if verdict not in VERDICTS + ("clear",): raise HttpError(400, "verdict must be confirmed, false_positive or clear")
    fp = os.path.join(d, "feedback.json"); fb = read_json(fp) if os.path.isfile(fp) else {}
    if verdict == "clear": fb.pop(fid, None)
    else: fb[fid] = {"verdict": verdict, "comment": str(req.get("comment", ""))[:1000]}
    with open(fp, "w", encoding="utf8") as f: json.dump(fb, f, indent=1)
    T = read_json(os.path.join(d, "threats.json")); A = read_json(os.path.join(d, "architecture.json"))
    for t in T["findings"]: t.pop("reviewer", None)
    T["feedback"] = apply_feedback(T["findings"], fb)
    with open(os.path.join(d, "threats.json"), "w", encoding="utf8") as f: json.dump(T, f, indent=1)
    with open(os.path.join(d, "threats.sarif"), "w", encoding="utf8") as f: json.dump(to_sarif(A, T["findings"], T.get("source")), f, indent=1)
    write_report(os.path.join(d, "report.md"), A, T["findings"], T["attack_paths"], T["metrics"], T["validation"], T["llm"], T.get("source"))
    return {"threats": T}

def evaluation(which):
    p = os.path.join(EVAL, {"latest": "latest.json", "quick": "ui_quick.json"}.get(which, "latest.json"))
    if not os.path.isfile(p): raise HttpError(404, "no evaluation results yet: run python -m trace_tool.evaluation (or Run quick evaluation)")
    return read_json(p)

def quick_evaluation():
    from .evaluation.__main__ import evaluate
    bench = os.path.join(os.path.dirname(HERE), "trace_bench")
    if not os.path.isdir(bench): raise HttpError(400, f"benchmark folder not found: {bench}")
    with LOCK: res = evaluate(bench, ["pattern", "trace"], osv=os.path.isfile(os.path.join(os.path.expanduser("~"), ".trace_tool", "osv.sqlite")), repeat=2, log=lambda *a: None)
    os.makedirs(EVAL, exist_ok=True)
    with open(os.path.join(EVAL, "ui_quick.json"), "w", encoding="utf8") as f: json.dump(res, f, indent=1)
    return res

# ----------------------------------------------------------------------------- HTTP
class H(BaseHTTPRequestHandler):
    server_version = "TRACE"; sys_version = ""

    def send(self, code, body, ctype="application/json", extra=None, nonce=None):
        b = body.encode("utf8") if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ctype + "; charset=utf-8"); self.send_header("Content-Length", str(len(b)))
        csp = "default-src 'none'; connect-src 'self'; img-src 'self' data:; style-src 'unsafe-inline'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"
        self.send_header("Content-Security-Policy", csp + (f"; script-src 'nonce-{nonce}'" if nonce else ""))
        for k, v in (("X-Content-Type-Options", "nosniff"), ("X-Frame-Options", "DENY"), ("Referrer-Policy", "no-referrer"), ("Cache-Control", "no-store"),
                     ("Cross-Origin-Opener-Policy", "same-origin"), ("Cross-Origin-Resource-Policy", "same-origin")): self.send_header(k, v)
        for k, v in (extra or {}).items(): self.send_header(k, v)
        self.end_headers(); self.wfile.write(b)

    def jsend(self, code, obj): self.send(code, json.dumps(obj, default=list))

    def check(self, api):
        port = self.server.server_address[1]
        if self.headers.get("Host", "") not in (f"127.0.0.1:{port}", f"localhost:{port}"): raise HttpError(403, "bad Host header")
        origin = self.headers.get("Origin")
        if origin and origin not in (f"http://127.0.0.1:{port}", f"http://localhost:{port}"): raise HttpError(403, "cross-origin request refused")
        if api and not secrets.compare_digest(self.headers.get("X-Trace-Token", ""), TOKEN): raise HttpError(403, "missing or wrong X-Trace-Token (reload the page)")

    def body(self):
        if not self.headers.get("Content-Type", "").startswith("application/json"): raise HttpError(415, "expected application/json")
        n = int(self.headers.get("Content-Length") or 0)
        if n > MAX_BODY: raise HttpError(413, "request body too large")
        try: data = json.loads(self.rfile.read(n) or b"{}")
        except ValueError: raise HttpError(400, "invalid JSON")
        if not isinstance(data, dict): raise HttpError(400, "expected a JSON object")
        return data

    def handle_api(self, method):
        u = urlsplit(self.path); q = {k: v[0] for k, v in parse_qs(u.query).items()}
        if method == "GET" and u.path in ("/", "/index.html"):
            self.check(False); nonce = secrets.token_urlsafe(16)
            with open(os.path.join(HERE, "web.html"), encoding="utf8") as f: html = f.read()
            return self.send(200, html.replace("__TRACE_TOKEN__", TOKEN).replace("__NONCE__", nonce), "text/html", nonce=nonce)
        if not u.path.startswith("/api/"): raise HttpError(404, "not found")
        self.check(True)
        routes = {("GET", "/api/repos"): lambda: suggested_repos(), ("GET", "/api/models"): lambda: ollama_models(),
                  ("GET", "/api/runs"): lambda: list_runs(), ("GET", "/api/run"): lambda: load_run(q.get("name")),
                  ("GET", "/api/eval"): lambda: evaluation(q.get("which", "latest")),
                  ("POST", "/api/run"): lambda: analyze(self.body()), ("POST", "/api/feedback"): lambda: feedback(self.body()),
                  ("POST", "/api/eval/quick"): lambda: quick_evaluation()}
        if method == "GET" and u.path == "/api/file":
            fn = q.get("file")
            if fn not in FILES: raise HttpError(400, "unknown file")
            with open(os.path.join(run_dir(q.get("name")), fn), "rb") as f: data = f.read()
            return self.send(200, data, FILES[fn], {"Content-Disposition": f'attachment; filename="{fn}"'})
        fn = routes.get((method, u.path))
        if fn is None: raise HttpError(404, "not found")
        self.jsend(200, fn())

    def dispatch(self, method):
        try: self.handle_api(method)
        except HttpError as e: self.jsend(e.code, {"error": str(e)})
        except Exception as e:
            print("[web] error:", traceback.format_exc()); self.jsend(500, {"error": f"{type(e).__name__}: {e}"})
    def do_GET(self): self.dispatch("GET")
    def do_POST(self): self.dispatch("POST")
    def log_message(self, fmt, *a): print("[web]", fmt % a)

def serve(port=8765):
    srv = ThreadingHTTPServer(("127.0.0.1", port), H)
    print(f"TRACE UI on http://127.0.0.1:{srv.server_address[1]}  (runs saved under {RUNS}; Ctrl+C to stop)")
    return srv

if __name__ == "__main__":
    from .config import load_env
    load_env()
    ap = argparse.ArgumentParser(prog="trace_tool.web"); ap.add_argument("--port", type=int, default=8765); a = ap.parse_args()
    srv = serve(a.port)
    try: srv.serve_forever()
    except KeyboardInterrupt: pass
