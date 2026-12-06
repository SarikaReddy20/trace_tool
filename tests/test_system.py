"""End-to-end and integration tests: pipeline + outputs, SARIF, evaluation metrics and baselines, web server security."""
import http.client, json, os, shutil, tempfile, threading, unittest
from trace_tool import pipeline, web
from trace_tool.sarif import to_sarif
from trace_tool.report import lbl, mermaid
from trace_tool.validate import apply_feedback
from trace_tool.evaluation import metrics as M, baselines as B

FX = os.path.join(os.path.dirname(__file__), "fixtures")

class Pipeline(unittest.TestCase):
    @classmethod
    def setUpClass(cls): cls.res = pipeline.run(os.path.join(FX, "mini_express"))
    def test_ids_renumbered_and_sorted(self):
        F = self.res["findings"]; self.assertEqual([t["id"] for t in F], [f"T{i + 1}" for i in range(len(F))])
        rank = [pipeline.ORDER[t["severity"]] for t in F if t["status"] != "rejected"]; self.assertEqual(rank, sorted(rank))
    def test_outputs_written(self):
        out = tempfile.mkdtemp()
        try:
            pipeline.write_outputs(self.res, out)
            for n in ("architecture.json", "architecture.compact.txt", "threats.json", "threats.sarif", "report.md"): self.assertTrue(os.path.isfile(os.path.join(out, n)), n)
            with open(os.path.join(out, "report.md"), encoding="utf8") as f: self.assertIn("```mermaid", f.read())
        finally: shutil.rmtree(out)
    def test_cli_fail_on(self):
        from trace_tool.__main__ import main
        out = tempfile.mkdtemp()
        try: self.assertEqual(main([os.path.join(FX, "mini_express"), "--out", out, "--fail-on", "Critical"]), 1)
        finally: shutil.rmtree(out)

class Sarif(unittest.TestCase):
    def test_structure_and_locations(self):
        res = pipeline.run(os.path.join(FX, "mini_flask")); s = to_sarif(res["arch"], res["findings"])
        self.assertEqual(s["version"], "2.1.0"); run = s["runs"][0]
        rules = {r["id"] for r in run["tool"]["driver"]["rules"]}
        for r in run["results"]:
            self.assertIn(r["ruleId"], rules); self.assertIn(r["level"], ("error", "warning", "note"))
            for loc in r["locations"]: self.assertNotIn("\\", loc["physicalLocation"]["artifactLocation"]["uri"])
        self.assertTrue(any(r["locations"] for r in run["results"]))
    def test_rejected_findings_left_out(self):
        res = pipeline.run(os.path.join(FX, "mini_flask")); res["findings"][0]["status"] = "rejected"
        self.assertEqual(len(to_sarif(res["arch"], res["findings"])["runs"][0]["results"]), sum(t["status"] != "rejected" for t in res["findings"]))

class ReportSafety(unittest.TestCase):
    def test_mermaid_labels_cannot_break_out(self):
        evil = 'x"]\nclick NET href "javascript:alert(1)"\n%%{init}%%'
        self.assertFalse(set(lbl(evil)) & set('"[]{}<>\n'))
        A = {"components": [{"id": "C1", "name": evil, "kind": evil}], "datastores": [], "externals": [{"id": "X1", "host": evil}], "entrypoints": [], "flows": []}
        self.assertEqual(len(mermaid(A).splitlines()), 4)   # header, NET, C1, X1: no injected lines
    def test_feedback_ignores_unknown_verdicts(self):
        F = [{"id": "T1"}, {"id": "T2"}, {"id": "T3"}]
        st = apply_feedback(F, {"T1": {"verdict": "confirmed"}, "T2": {"verdict": "<script>"}, "T3": "junk"})
        self.assertEqual((st["confirmed"], st["reviewed"]), (1, 1)); self.assertNotIn("reviewer", F[1])

class Metrics(unittest.TestCase):
    gold = {"threats": [{"gid": "G1", "framework": "STRIDE", "categories": ["Tampering"], "routes": [], "files": ["app.py"], "keywords": "sql"},
                        {"gid": "G2", "framework": "STRIDE", "categories": ["Spoofing"], "routes": [], "files": ["auth.py"], "keywords": ""}]}
    def f(self, i, cat, title, file, status="validated"):
        return {"id": i, "framework": "STRIDE", "category": cat, "title": title, "evidence": [{"kind": "code", "file": file, "line": 1}], "status": status, "severity": "High"}
    def test_precision_recall_fpr(self):
        F = [self.f("T1", "Tampering", "SQL injection", "app.py"), self.f("T2", "Denial of Service", "ReDoS", "app.py"), self.f("T3", "Tampering", "SQL injection", "x.py", "rejected")]
        s = M.score(F, self.gold)
        self.assertEqual((s["findings"], s["matched_findings"], s["gold_found"]), (2, 1, 1))
        self.assertEqual((s["precision"], s["recall"]), (0.5, 0.5)); self.assertEqual(s["missed"], ["G2"])
        self.assertEqual(s["cells"], {"tp": 1, "fp": 1, "fn": 1, "tn": 10}); self.assertEqual(s["fpr"], round(1 / 11, 3))
    def test_keyword_and_file_required(self):
        self.assertFalse(M.gold_match(self.f("T1", "Tampering", "Path traversal", "app.py"), self.gold["threats"][0]))
        self.assertFalse(M.gold_match(self.f("T1", "Tampering", "SQL injection", "other.py"), self.gold["threats"][0]))
    def test_consistency_ignores_renumbering(self):
        a = [self.f("T1", "Tampering", "SQL injection", "app.py")]; b = [dict(a[0], id="T7")]
        self.assertEqual(M.jaccard(a, b), 1.0)
    def test_gold_files_are_well_formed(self):
        for name in M.gold_repos():
            g = M.load_gold(name); self.assertTrue(g["threats"])
            for t in g["threats"]:
                self.assertIn(t["framework"], ("STRIDE", "LINDDUN")); self.assertTrue(t["categories"])
                for c in t["categories"]: self.assertIn((t["framework"], c), M.CELLS)

class Baselines(unittest.TestCase):
    def test_pattern_scan_finds_obvious_sinks(self):
        rules = {t["rule"] for t in B.pattern_scan(os.path.join(FX, "mini_flask"))}
        for r in ("PAT-sqli", "PAT-deser", "PAT-debug", "PAT-redirect"): self.assertIn(r, rules)
        for t in B.pattern_scan(os.path.join(FX, "mini_express")):
            for e in t["evidence"]: self.assertEqual(e["file"], "app.js"); self.assertGreater(e["line"], 0)
    def test_raw_prompt_respects_budget(self):
        text, info = B.raw_prompt(os.path.join(FX, "mini_express"), budget_tokens=50)
        self.assertLessEqual(info["input_tokens"], 50); self.assertEqual(info["files_included"] + info["files_left_out"], 1)
    def test_raw_llm_failure_is_soft(self):
        os.environ["OLLAMA_HOST"] = "http://127.0.0.1:9"
        try: F, st = B.raw_llm(os.path.join(FX, "mini_flask"), "x", timeout=5)
        finally: os.environ.pop("OLLAMA_HOST")
        self.assertEqual(F, []); self.assertIsNotNone(st["error"])

class EnvConfig(unittest.TestCase):
    def test_env_file_loading(self):
        from trace_tool.config import load_env, parse
        self.assertEqual(parse('A=1\n# c\nexport B="two words"\nC=x # note\nlower=no\nD=\'q\'\ngarbage\n'), {"A": "1", "B": "two words", "C": "x", "D": "q"})
        tmp = tempfile.mkdtemp(); p = os.path.join(tmp, ".env")
        keys = ("TRACE_T_NEW", "TRACE_T_SET", "TRACE_T_EMPTY")
        try:
            with open(p, "w", encoding="utf8") as f: f.write("TRACE_T_NEW=from-file\nTRACE_T_SET=from-file\nTRACE_T_EMPTY=\n")
            os.environ["TRACE_T_SET"] = "real"
            self.assertEqual(load_env([p]), ["TRACE_T_NEW"])
            self.assertEqual((os.environ["TRACE_T_NEW"], os.environ["TRACE_T_SET"]), ("from-file", "real")); self.assertNotIn("TRACE_T_EMPTY", os.environ)
        finally:
            for k in keys: os.environ.pop(k, None)
            shutil.rmtree(tmp)
    def test_example_and_ignore_files(self):
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        with open(os.path.join(root, ".gitignore"), encoding="utf8") as f: ign = f.read().split()
        self.assertIn(".env", ign); self.assertIn("!.env.example", ign)
        with open(os.path.join(root, ".env.example"), encoding="utf8") as f: ex = f.read()
        for k in ("ANTHROPIC_API_KEY", "OLLAMA_HOST", "TRACE_LLM_TIMEOUT"): self.assertIn(k + "=", ex)
        self.assertRegex(ex, r"(?m)^ANTHROPIC_API_KEY=$")   # the template never contains a real key

class GitSource(unittest.TestCase):
    def test_url_parsing(self):
        from trace_tool.gitsrc import parse
        self.assertEqual(parse("https://github.com/OWASP/NodeGoat"), ("https://github.com/OWASP/NodeGoat", "https://github.com/OWASP/NodeGoat", None, "NodeGoat"))
        self.assertEqual(parse("https://github.com/appsecco/dvna.git")[3], "dvna")
        self.assertEqual(parse("https://github.com/we45/Vulnerable-Flask-App/tree/master")[2:], ("master", "Vulnerable-Flask-App"))
        self.assertEqual(parse("https://gitlab.com/group/proj/-/tree/dev")[2], "dev")
        clone_url, shown, _, _ = parse("https://user:s3cret@github.com/acme/app")
        self.assertIn("s3cret", clone_url); self.assertNotIn("s3cret", shown)
    def test_dangerous_urls_refused(self):
        from trace_tool.gitsrc import parse, GitError
        for bad in ("ext::sh -c touch% /tmp/pwned", "file:///etc", "ssh://git@github.com/a/b", "git@github.com:a/b.git", "git://github.com/a/b",
                    "http://github.com/a/b", "--upload-pack=touch /tmp/x", "https://github.com/a/b?x=1", "https://github.com/a/../../b",
                    "https://github.com/only", "https://github.com/a/b c", ""):
            with self.assertRaises(GitError, msg=bad): parse(bad)
        for ref in ("--upload-pack=x", "a..b", "a b", "-x"):
            with self.assertRaises(GitError, msg=ref): parse("https://github.com/a/b", ref)
    def test_resolve_local_and_missing(self):
        from trace_tool.gitsrc import resolve, GitError, is_git_url
        self.assertEqual(resolve(FX), (FX, None)); self.assertTrue(is_git_url("ext::sh")); self.assertFalse(is_git_url(FX))
        with self.assertRaises(GitError): resolve(os.path.join(FX, "does-not-exist"))
    def test_offline_clone_turns_symlinks_into_files(self):
        import subprocess  # builds a local fixture repo with git, fixed arguments  # nosec B404
        from trace_tool.gitsrc import clone, _git, _rmtree
        tmp = tempfile.mkdtemp(); src = os.path.join(tmp, "src"); shutil.copytree(os.path.join(FX, "mini_flask"), src)
        g = lambda *a, **k: subprocess.run([_git(), "-C", src, *a], check=True, capture_output=True, text=True, **k).stdout.strip()  # absolute git, argument list  # nosec B603
        try:
            g("init", "-q"); g("config", "user.email", "t@example.invalid"); g("config", "user.name", "t"); g("add", ".")
            blob = g("hash-object", "-w", "--stdin", input="../../../../secret.txt")   # a symlink pointing outside the repo
            g("update-index", "--add", "--cacheinfo", f"120000,{blob},evil_link"); g("commit", "-q", "-m", "x")
            info = clone(src, cache=os.path.join(tmp, "cache"), _protocol="file")
            self.assertTrue(os.path.isfile(os.path.join(info["path"], "app.py"))); self.assertEqual(len(info["commit"]), 40)
            link = os.path.join(info["path"], "evil_link"); self.assertFalse(os.path.islink(link))
            with open(link, encoding="utf8") as f: self.assertEqual(f.read(), "../../../../secret.txt")
            res = pipeline.run(info["path"]); self.assertTrue(res["findings"])
        finally: _rmtree(tmp)
    def test_sarif_and_report_carry_provenance(self):
        res = pipeline.run(os.path.join(FX, "mini_flask")); res["source"] = {"url": "https://github.com/acme/app", "ref": "main", "commit": "a" * 40}
        s = to_sarif(res["arch"], res["findings"], res["source"]); vcp = s["runs"][0]["versionControlProvenance"][0]
        self.assertEqual((vcp["repositoryUri"], vcp["revisionId"]), ("https://github.com/acme/app", "a" * 40))
        out = tempfile.mkdtemp()
        try:
            pipeline.write_outputs(res, out)
            with open(os.path.join(out, "report.md"), encoding="utf8") as f: self.assertIn("Source: https://github.com/acme/app", f.read())
        finally: shutil.rmtree(out)

class FinetuneSafety(unittest.TestCase):
    def test_model_names_validated(self):
        import argparse
        from trace_tool.finetune.install_ollama import model_name
        self.assertEqual(model_name("qwen2.5-coder:7b"), "qwen2.5-coder:7b")
        for bad in ("--help", "-f", "a b", "x;rm -rf /", ""):
            with self.assertRaises(argparse.ArgumentTypeError): model_name(bad)
    def test_zip_slip_refused(self):
        import zipfile
        from trace_tool.finetune.export_local import find_adapter
        tmp = tempfile.mkdtemp()
        try:
            evil = os.path.join(tmp, "evil.zip")
            with zipfile.ZipFile(evil, "w") as z: z.writestr("../../outside.txt", "x"); z.writestr("adapter_config.json", "{}")
            with self.assertRaises(SystemExit): find_adapter(evil, tmp)
            self.assertFalse(os.path.exists(os.path.join(os.path.dirname(tmp), "outside.txt")))
            good = os.path.join(tmp, "good.zip")
            with zipfile.ZipFile(good, "w") as z: z.writestr("runs/adapter/adapter_config.json", "{}"); z.writestr("runs/adapter/adapter_model.safetensors", "x")
            self.assertTrue(find_adapter(good, tmp).replace("\\", "/").endswith("runs/adapter"))
        finally: shutil.rmtree(tmp)

class WebSecurity(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(); cls.old = web.RUNS; web.RUNS = os.path.join(cls.tmp, "runs")
        cls.srv = web.serve(0); cls.port = cls.srv.server_address[1]
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()
    @classmethod
    def tearDownClass(cls): cls.srv.shutdown(); cls.srv.server_close(); web.RUNS = cls.old; shutil.rmtree(cls.tmp)
    def req(self, method, path, body=None, token=True, host=None, origin=None, ctype="application/json"):
        c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=60)
        h = {"Host": host or f"127.0.0.1:{self.port}"}
        if token: h["X-Trace-Token"] = web.TOKEN
        if origin: h["Origin"] = origin
        data = None
        if body is not None: data = body if isinstance(body, bytes) else json.dumps(body).encode(); h["Content-Type"] = ctype
        c.request(method, path, body=data, headers=h); r = c.getresponse(); raw = r.read(); c.close()
        return r.status, dict(r.getheaders()), raw
    def test_page_has_token_nonce_and_headers(self):
        st, h, raw = self.req("GET", "/", token=False); html = raw.decode()
        self.assertEqual(st, 200); self.assertIn(web.TOKEN, html); self.assertNotIn("__NONCE__", html)
        self.assertIn("script-src 'nonce-", h["Content-Security-Policy"]); self.assertIn("frame-ancestors 'none'", h["Content-Security-Policy"])
        self.assertEqual(h["X-Content-Type-Options"], "nosniff")
    def test_api_requires_token(self): self.assertEqual(self.req("GET", "/api/runs", token=False)[0], 403)
    def test_dns_rebinding_host_refused(self): self.assertEqual(self.req("GET", "/", token=False, host="evil.example:80")[0], 403)
    def test_cross_origin_post_refused(self):
        self.assertEqual(self.req("POST", "/api/run", {"repo": FX}, origin="https://evil.example")[0], 403)
    def test_run_name_traversal_refused(self):
        for name in ("../../etc", "..", "a/../../b", "C:\\Windows", ".hidden"):
            self.assertIn(self.req("GET", "/api/run?name=" + name.replace("\\", "%5C").replace("/", "%2F"))[0], (400, 404), name)
    def test_body_limits(self):
        self.assertEqual(self.req("POST", "/api/run", b"x" * (web.MAX_BODY + 1))[0], 413)
        self.assertEqual(self.req("POST", "/api/run", b"{}", ctype="text/plain")[0], 415)
        self.assertEqual(self.req("POST", "/api/run", b"[1]")[0], 400)
    def test_errors_have_no_stack_trace(self):
        st, _, raw = self.req("POST", "/api/run", {"repo": os.path.join(self.tmp, "missing")})
        self.assertEqual(st, 400); self.assertNotIn("Traceback", raw.decode())
    def test_analyze_feedback_download_flow(self):
        st, _, raw = self.req("POST", "/api/run", {"repo": os.path.join(FX, "mini_flask"), "llm": "none"}); self.assertEqual(st, 200)
        R = json.loads(raw); name, fid = R["name"], R["threats"]["findings"][0]["id"]
        st, _, raw = self.req("POST", "/api/feedback", {"name": name, "id": fid, "verdict": "confirmed", "comment": "checked"}); self.assertEqual(st, 200)
        T = json.loads(raw)["threats"]; self.assertEqual(T["feedback"]["confirmed"], 1)
        self.assertEqual(self.req("POST", "/api/feedback", {"name": name, "id": fid, "verdict": "nope"})[0], 400)
        runs = json.loads(self.req("GET", "/api/runs")[2]); self.assertEqual(runs[0]["name"], name); self.assertEqual(runs[0]["reviewed"], 1)
        st, h, raw = self.req("GET", f"/api/file?name={name}&file=threats.sarif"); self.assertEqual(st, 200); self.assertIn("attachment", h["Content-Disposition"])
        self.assertEqual(json.loads(raw)["version"], "2.1.0")
        self.assertEqual(self.req("GET", f"/api/file?name={name}&file=..%2F..%2Fsecret.txt")[0], 400)
        self.assertEqual(self.req("POST", "/api/run", {"repo": os.path.join(FX, "mini_flask"), "llm": "evil"})[0], 400)
        self.assertEqual(self.req("POST", "/api/run", {"repo": os.path.join(FX, "mini_flask"), "llm": "ollama", "model": "x; rm -rf /"})[0], 400)
    def test_git_urls_validated_before_cloning(self):
        for repo, ref in (("ext::sh -c calc", None), ("file:///C:/Windows", None), ("git@github.com:a/b.git", None),
                          ("https://github.com/a/b", "--upload-pack=x"), (os.path.join(FX, "mini_flask"), "main")):
            st, _, raw = self.req("POST", "/api/run", {"repo": repo, "ref": ref})
            self.assertEqual(st, 400, repo); self.assertNotIn("Traceback", raw.decode())

if __name__ == "__main__": unittest.main()
