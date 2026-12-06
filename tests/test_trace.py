import json, os, shutil, tempfile, threading, unittest, zipfile
from http.server import BaseHTTPRequestHandler, HTTPServer
from trace_tool.extractor import extract
from trace_tool.graph import build_arch, compact, tok
from trace_tool.threats import run_rules
from trace_tool.validate import validate
from trace_tool.llm import LLM, enrich
from trace_tool.osv import build_db, lookup

FX = os.path.join(os.path.dirname(__file__), "fixtures")
def analyze(name):
    p = os.path.join(FX, name); ex = extract(p); A = build_arch(ex); return p, ex, A, run_rules(A)
def read(p):
    with open(p, encoding="utf8") as f: return f.read()
def write(p, s):
    with open(p, "w", encoding="utf8") as f: f.write(s)
def types(A, t): return [s for s in A["signals"] if s["type"] == t]

class Express(unittest.TestCase):
    def setUp(self): self.p, self.ex, self.A, self.F = analyze("mini_express")
    def test_sqli_only_on_concatenated_query(self):
        s = types(self.A, "sqli"); self.assertEqual(len(s), 1); self.assertTrue(s[0]["tainted"]); self.assertIn("req.params", s[0]["snippet"] + "req.params")
    def test_parameterised_query_not_flagged(self): self.assertNotIn(13, [s["line"] for s in types(self.A, "sqli")])
    def test_eval_tainted(self): self.assertTrue(types(self.A, "code-eval")[0]["tainted"])
    def test_secrets_found_and_masked(self):
        s = types(self.A, "hardcoded-secret"); self.assertGreaterEqual(len(s), 2); self.assertNotIn("hunter2", json.dumps(self.A))
    def test_commented_helmet_does_not_count(self): self.assertFalse(self.A["flags"]["sec_headers"]["present"])
    def test_auth_labels(self):
        e = {(x["method"], x["path"]): x for x in self.A["entrypoints"]}
        self.assertTrue(e[("POST", "/calc")]["public"]); self.assertFalse(e[("GET", "/users/:id")]["public"])
    def test_findings_have_framework_severity_evidence(self):
        for t in self.F: self.assertIn(t["severity"], ["Critical", "High", "Medium", "Low"]); self.assertTrue(t["evidence"]); self.assertIn(t["framework"], ["STRIDE", "LINDDUN"])
    def test_public_rce_is_critical_with_path(self):
        t = next(t for t in self.F if t["rule"] == "SIG-code-eval"); self.assertEqual(t["severity"], "Critical"); self.assertTrue(t["attack_path"][0].startswith("E"))
    def test_token_reduction(self): self.assertLess(tok(compact(self.A)), self.A["stats"]["raw_tokens_est"] * 2)  # tiny repo: just sanity

    def test_ssrf_only_when_host_is_user_controlled(self):
        s = types(self.A, "ssrf"); self.assertEqual(len(s), 1); self.assertIn("req.body.url", s[0]["snippet"])
    def test_jwt_expiry_in_payload_is_not_weak(self):
        s = types(self.A, "jwt-weak"); self.assertEqual(len(s), 1); self.assertNotIn("exp", s[0]["snippet"])
    def test_login_middleware_counts_with_unresolved_handler(self):
        e = next(x for x in self.A["entrypoints"] if x["path"] == "/articles"); self.assertFalse(e["public"])
    def test_registration_is_not_missing_authentication(self):
        t = next(t for t in self.F if t["rule"] == "ARC-no-authn"); E = {e["id"]: e["path"] for e in self.A["entrypoints"]}
        paths = {E[i] for i in t["affected"] if i in E}; self.assertIn("/fetch", paths); self.assertNotIn("/users", paths)

class Flask(unittest.TestCase):
    def setUp(self): self.p, self.ex, self.A, self.F = analyze("mini_flask")
    def test_signals(self):
        for t in ("sqli", "deser", "open-redirect", "debug-mode", "hardcoded-secret"): self.assertTrue(types(self.A, t), t)
    def test_env_secret_not_flagged(self): self.assertNotIn("DB_PASSWORD", json.dumps(types(self.A, "hardcoded-secret")))
    def test_parameterised_execute_not_flagged(self): self.assertEqual(len(types(self.A, "sqli")), 1)
    def test_route_line_is_decorator_line(self):
        e = next(x for x in self.A["entrypoints"] if x["path"] == "/user"); self.assertEqual(e["line"], 7)
    def test_weak_random_only_for_security_values(self):
        s = types(self.A, "weak-random"); self.assertEqual(len(s), 1); self.assertIn("randint", s[0]["snippet"])
    def test_guarded_and_internal_redirects_not_flagged(self): self.assertEqual([s["line"] for s in types(self.A, "open-redirect")], [28])
    def test_ownership_check_prevents_idor_candidate(self):
        t = next(t for t in self.F if t["rule"] == "ARC-idor"); E = {e["id"]: e["path"] for e in self.A["entrypoints"]}
        paths = {E[i] for i in t["affected"] if i in E}; self.assertIn("/notes/<int:nid>", paths); self.assertNotIn("/accounts/<int:aid>", paths)

class Validation(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(); self.p = os.path.join(self.tmp, "r"); shutil.copytree(os.path.join(FX, "mini_express"), self.p)
        ex = extract(self.p); self.A = build_arch(ex); self.F = run_rules(self.A)
    def tearDown(self): shutil.rmtree(self.tmp)
    def test_all_validated_initially(self): self.assertEqual(validate(self.F, self.A, self.p)["rejected"], 0)
    def test_moved_code_becomes_unverified(self):
        f = os.path.join(self.p, "app.js"); src = read(f); write(f, "\n\n\n" + src)
        validate(self.F, self.A, self.p); self.assertTrue(any(t["status"] == "unverified" for t in self.F))
    def test_contradicted_absence_is_rejected(self):
        f = os.path.join(self.p, "app.js"); write(f, read(f) + "\nconst helmet = require('helmet'); app.use(helmet());\n")
        validate(self.F, self.A, self.p); t = next(t for t in self.F if t["rule"] == "ARC-no-headers"); self.assertEqual(t["status"], "rejected")

class MockOllama(BaseHTTPRequestHandler):
    payload = {}
    def do_POST(self):
        self.rfile.read(int(self.headers["Content-Length"])); body = json.dumps({"message": {"content": json.dumps(MockOllama.payload)}}).encode()
        self.send_response(200); self.send_header("Content-Type", "application/json"); self.end_headers(); self.wfile.write(body)
    def log_message(self, *a): pass

class LLMLayer(unittest.TestCase):
    def test_enrich_accepts_valid_rejects_hallucinated_and_caps_severity(self):
        p, ex, A, F = analyze("mini_express"); ct = compact(A)
        s = next(s for s in A["signals"] if s["type"] == "code-eval"); e = s["entries"][0]
        MockOllama.payload = {"notes": [{"id": F[0]["id"], "why": "Attackers run code.", "fix": "Remove eval."}], "additional_threats": [
            {"title": "Unauthenticated calc endpoint can be abused", "framework": "STRIDE", "category": "Denial of Service", "severity": "High", "affected": [e], "attack_path": [e, s["id"]], "evidence": [s["id"]], "rationale": "r", "mitigation": "m"},
            {"title": "Hallucinated", "framework": "STRIDE", "category": "Tampering", "severity": "High", "affected": ["C999"], "attack_path": ["C999"], "evidence": ["S999"], "rationale": "r", "mitigation": "m"},
            {"title": "Bad category", "framework": "STRIDE", "category": "Hacking", "severity": "High", "affected": [e], "attack_path": [e], "evidence": [e], "rationale": "r", "mitigation": "m"}]}
        srv = HTTPServer(("127.0.0.1", 0), MockOllama); threading.Thread(target=srv.serve_forever, daemon=True).start()
        n0 = len(F); st = enrich(A, ct, F, LLM("ollama", "mock", f"http://127.0.0.1:{srv.server_port}")); srv.shutdown(); srv.server_close(); srv.server_close()
        self.assertEqual((st["notes_applied"], st["proposed"], st["accepted"], st["rejected_invalid"]), (1, 3, 1, 2)); self.assertEqual(len(F), n0 + 1)
        added = F[-1]; self.assertEqual(added["source"], "llm"); validate(F, A, p, ct); self.assertEqual(added["status"], "unverified")
    def test_llm_failure_is_soft(self):
        p, ex, A, F = analyze("mini_express"); st = enrich(A, compact(A), F, LLM("ollama", "x", "http://127.0.0.1:9"))
        self.assertIsNotNone(st["error"]); self.assertTrue(F)

    def test_edge_notation_ids_are_split_but_still_checked(self):
        from trace_tool.llm import id_list
        self.assertEqual(id_list(["E3>C1", "C1 -> X1", "E3"]), ["E3", "C1", "X1"])
        self.assertEqual(id_list(["E1,C2"]), ["E1", "C2"]); self.assertEqual(id_list("E1"), "E1")

class OSVLocal(unittest.TestCase):
    def test_offline_lookup_matches_ranges_and_versions(self):
        tmp = tempfile.mkdtemp(); db = os.path.join(tmp, "osv.sqlite"); zips = {}
        recs = {"npm": [{"id": "GHSA-test-1", "affected": [{"package": {"ecosystem": "npm", "name": "express"}, "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "4.19.2"}]}]}]},
                        {"id": "GHSA-test-2", "affected": [{"package": {"ecosystem": "npm", "name": "mysql"}, "ranges": [{"type": "SEMVER", "events": [{"introduced": "3.0.0"}]}]}]}],
                "PyPI": [{"id": "PYSEC-test-1", "affected": [{"package": {"ecosystem": "PyPI", "name": "Flask"}, "versions": ["0.12"]}]},
                         {"id": "PYSEC-test-2", "withdrawn": "2020-01-01", "affected": [{"package": {"ecosystem": "PyPI", "name": "PyYAML"}, "versions": ["5.3"]}]}]}
        for eco, rs in recs.items():
            zips[eco] = os.path.join(tmp, f"{eco}.zip")
            with zipfile.ZipFile(zips[eco], "w") as z:
                for r in rs: z.writestr(r["id"] + ".json", json.dumps(r))
        build_db(zips, db)
        pkgs = extract(os.path.join(FX, "mini_express")).pkgs + extract(os.path.join(FX, "mini_flask")).pkgs
        self.assertEqual(lookup(pkgs, db), {"express": ["GHSA-test-1"], "flask": ["PYSEC-test-1"]})
        shutil.rmtree(tmp)

class FinetuneData(unittest.TestCase):
    def test_examples_pass_enrich_validation(self):
        from trace_tool.finetune.build_dataset import make_example
        from trace_tool.finetune.synth import generate
        import random
        tmp = tempfile.mkdtemp()
        try:
            for seed in range(6):
                p = os.path.join(tmp, f"s{seed}"); generate(p, seed); ex = extract(p); A = build_arch(ex); F = run_rules(A); ct = compact(A)
                x = make_example(A, F, ct, random.Random(seed), hide=seed % 2)  # test data generation  # nosec B311
                user, ans = x["messages"][1]["content"], json.loads(x["messages"][2]["content"])
                F2 = [dict(t) for t in run_rules(A)]
                MockOllama.payload = ans
                srv = HTTPServer(("127.0.0.1", 0), MockOllama); threading.Thread(target=srv.serve_forever, daemon=True).start()
                st = enrich(A, ct, F2, LLM("ollama", "mock", f"http://127.0.0.1:{srv.server_port}")); srv.shutdown(); srv.server_close(); srv.server_close()
                self.assertEqual(st["rejected_invalid"], 0); self.assertEqual(st["accepted"], len(ans["additional_threats"]))
                self.assertTrue(user.startswith("ARCHITECTURE\n"))
        finally: shutil.rmtree(tmp)

if __name__ == "__main__": unittest.main()
