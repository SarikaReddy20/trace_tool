"""
Objective 2 (part 1): STRIDE + LINDDUN threat identification, classification, prioritisation and attack paths.

Deterministic first: every finding comes from an explicit rule over the architecture graph, so results are
reproducible and each one carries code/architecture evidence. The LLM layer (llm.py) only enriches / extends.

Severity = impact(1-5) x likelihood(1-5):  >=20 Critical, >=12 High, >=6 Medium, else Low.
  impact     : rule base, +1 if credentials/financial/health data is reachable on the path (cap 5)
  likelihood : exposure of the entry point (public/no-auth 5, authenticated 3, unreachable 1)
               -2 when the dangerous sink is not proven to receive user input
"""
import re

STRIDE = ["Spoofing", "Tampering", "Repudiation", "Information Disclosure", "Denial of Service", "Elevation of Privilege"]
LINDDUN = ["Linking", "Identifying", "Non-repudiation", "Detecting", "Data Disclosure", "Unawareness", "Non-compliance"]
SENSITIVE = {"credentials", "financial", "health"}
PERSONAL = {"pii", "identifier", "credentials", "financial", "health"}

def is_registration(e):
    """Self-registration: /signup, /register, or a POST to the users collection root (REST convention: POST /users, /api/v1/users)."""
    return "POST" in e["method"] and bool(re.search(r"signup|sign-up|register", e["path"], re.I) or re.match(r"^/(api/)?(v\d+/)?users?/?$", e["path"], re.I))

def severity(risk): return "Critical" if risk >= 20 else "High" if risk >= 12 else "Medium" if risk >= 6 else "Low"

# signal type -> (framework, category, title, impact, owasp, why, fix, goal, needs_taint)
SIG_RULES = {
 "sqli": ("STRIDE", "Tampering", "SQL injection via string-built query", 5, "A03:2021-Injection", "A query is assembled by concatenating/interpolating values, so attacker-controlled text can change the statement.", "Use parameterised queries / ORM bindings; never concatenate input into SQL.", "read or modify the datastore", True),
 "nosqli": ("STRIDE", "Tampering", "NoSQL injection via server-side JS ($where)", 5, "A03:2021-Injection", "A $where clause is built from interpolated values and is evaluated as JavaScript by the database.", "Remove $where; use structured query operators and validate/cast inputs.", "read or modify the datastore", True),
 "cmd-exec": ("STRIDE", "Elevation of Privilege", "OS command execution with dynamic input", 5, "A03:2021-Injection", "A shell command is built from dynamic values and executed on the host.", "Avoid shells; use execFile/subprocess with argument arrays and strict allow-lists.", "execute commands on the host", True),
 "code-eval": ("STRIDE", "Elevation of Privilege", "Dynamic code evaluation (eval/Function/exec)", 5, "A03:2021-Injection", "Input reaches an evaluator that runs it as code in the application process.", "Replace eval with a safe parser (e.g. Number(), JSON.parse); never evaluate user input.", "remote code execution", True),
 "deser": ("STRIDE", "Elevation of Privilege", "Unsafe deserialization", 5, "A08:2021-Software and Data Integrity Failures", "Untrusted data is deserialised with a library that can instantiate objects / run code.", "Use data-only formats (JSON) with schema validation; avoid pickle/node-serialize/yaml.load.", "remote code execution", False),
 "path-read": ("STRIDE", "Information Disclosure", "Path traversal on file read", 4, "A01:2021-Broken Access Control", "A file path is derived from user input without canonicalisation or allow-listing.", "Resolve against a fixed base directory and reject paths that escape it.", "read arbitrary files", False),
 "path-write": ("STRIDE", "Tampering", "Path traversal on file write", 4, "A01:2021-Broken Access Control", "A file path used for writing/deleting derives from user input.", "Use generated file names and a fixed base directory.", "overwrite or delete files", False),
 "ssrf": ("STRIDE", "Information Disclosure", "Server-side request forgery (user-controlled URL)", 4, "A10:2021-Server-Side Request Forgery", "The server fetches a URL built from user input, so it can be pointed at internal services.", "Allow-list destination hosts, block private IP ranges, and do not follow redirects blindly.", "reach internal services / metadata endpoints", False),
 "open-redirect": ("STRIDE", "Spoofing", "Open redirect", 3, "A01:2021-Broken Access Control", "The redirect target comes straight from a request parameter, enabling phishing via trusted links.", "Redirect only to allow-listed or relative paths.", "phish users via a trusted domain", False),
 "reflected-output": ("STRIDE", "Tampering", "User input reflected in response (XSS/SSTI candidate)", 3, "A03:2021-Injection", "Request data is written into the response without evident encoding.", "Output-encode for the context; use templating with auto-escaping; add CSP.", "script execution in victims' browsers", False),
 "xxe": ("STRIDE", "Information Disclosure", "XML external entity processing enabled", 4, "A05:2021-Security Misconfiguration", "The XML parser is configured to expand external entities.", "Disable entity expansion/DTD loading (noent:false).", "read local files via XML", False),
 "weak-hash": ("STRIDE", "Information Disclosure", "Weak hash algorithm (MD5/SHA-1)", 3, "A02:2021-Cryptographic Failures", "MD5/SHA-1 are broken for password/integrity use and cheap to brute-force.", "Use bcrypt/argon2/scrypt for passwords and SHA-256+ for integrity.", "recover secrets from hashes", False),
 "hardcoded-secret": ("STRIDE", "Spoofing", "Hard-coded secret or credential in source", 4, "A02:2021-Cryptographic Failures", "A secret value is committed to source, so anyone with the code can forge sessions/tokens or log in.", "Load secrets from environment/secret manager; rotate the exposed values.", "impersonate users or services", False),
 "cred-uri": ("STRIDE", "Information Disclosure", "Credentials embedded in connection URI", 4, "A02:2021-Cryptographic Failures", "A connection string with user:password is stored in source.", "Move credentials to a secret store / environment variables.", "access the backing service", False),
 "jwt-weak": ("STRIDE", "Spoofing", "Weak JWT handling", 4, "A07:2021-Identification and Authentication Failures", "Tokens are issued without expiry or verified with signature checks disabled / alg none.", "Set short expiry, pin algorithms, never disable signature verification.", "forge or replay tokens", False),
 "session-insecure": ("STRIDE", "Spoofing", "Insecure session cookie configuration", 3, "A05:2021-Security Misconfiguration", "Session cookies lack Secure/HttpOnly protections, easing theft or interception.", "Set secure, httpOnly and sameSite on session cookies.", "hijack sessions", False),
 "cors-open": ("STRIDE", "Information Disclosure", "Overly permissive CORS", 3, "A05:2021-Security Misconfiguration", "Any origin may call the API from a browser.", "Restrict allowed origins to an explicit list.", "cross-origin data access", False),
 "debug-mode": ("STRIDE", "Information Disclosure", "Debug mode enabled", 3, "A05:2021-Security Misconfiguration", "Debug mode exposes stack traces and (in Flask) an interactive console.", "Disable debug outside local development.", "expose internals / code execution console", False),
 "tls-verify-off": ("STRIDE", "Tampering", "TLS certificate verification disabled", 4, "A02:2021-Cryptographic Failures", "Outbound HTTPS requests do not validate certificates, enabling man-in-the-middle.", "Remove verify=False; trust a proper CA bundle.", "intercept outbound traffic", False),
 "weak-random": ("STRIDE", "Spoofing", "Predictable randomness used for security values", 3, "A02:2021-Cryptographic Failures", "Math.random/random is not cryptographically secure and is used near tokens/passwords.", "Use crypto.randomBytes / secrets module.", "guess tokens", False),
 "redos": ("STRIDE", "Denial of Service", "Regular expression prone to catastrophic backtracking", 3, "CWE-1333", "A nested quantifier can take exponential time on crafted input, blocking the event loop/worker.", "Rewrite the regex without nested quantifiers or add input length limits.", "exhaust CPU with one request", False),
 "stack-leak": ("STRIDE", "Information Disclosure", "Stack trace returned to client", 2, "A05:2021-Security Misconfiguration", "Error details are sent in the response.", "Return generic errors; log details server-side.", "learn internals", False),
 "user-enum": ("LINDDUN", "Detecting", "User enumeration via distinct login error messages", 2, "A07:2021-Identification and Authentication Failures", "Login returns different messages for unknown user vs wrong password, revealing which accounts exist.", "Return one generic message and constant-time behaviour for both cases.", "confirm which people have accounts", False),
}
DATA_BUMP = {"sqli", "nosqli", "path-read", "ssrf", "xxe", "deser", "code-eval", "cmd-exec", "cred-uri"}
GLOBAL_L = {"hardcoded-secret": 4, "cred-uri": 4, "session-insecure": 3, "cors-open": 3, "debug-mode": 3, "tls-verify-off": 3, "jwt-weak": 3, "weak-hash": 3, "stack-leak": 3, "redos": 3, "weak-random": 3}

def ev_sig(s): return {"kind": "code", "id": s["id"], "file": s["file"], "line": s["line"], "snippet": s["snippet"], "check": s["check"]}
def ev_entry(e): return {"kind": "code", "id": e["id"], "file": e["file"], "line": e["line"], "snippet": e["snippet"], "check": e["snippet"][:30]}
def ev_absent(A, key):
    f = A["flags"][key]; return {"kind": "absence", "id": "APP", "flag": key, "pattern": f["pattern"], "scope": f.get("scope", "code"), "desc": f"no '{key}' control found in {f.get('scope','code')}"}

class Engine:
    def __init__(self, A):
        self.A = A; self.E = {e["id"]: e for e in A["entrypoints"]}; self.C = {c["id"]: c for c in A["components"]}
        self.S = {s["id"]: s for s in A["signals"]}; self.out = []; self.n = 0
        self.personal = bool(PERSONAL & set(A["app_data"]))
        # open self-registration makes "requires a login" a weak barrier
        self.open_reg = any(e["public"] and is_registration(e) for e in A["entrypoints"])
    def exposure(self, eids):
        ents = [self.E[i] for i in eids if i in self.E]
        return 5 if any(e["public"] for e in ents) else (4 if self.open_reg else 3) if ents else 1
    def tags(self, eids, comps=()):
        t = set()
        for i in eids: t |= set(self.E[i]["data"]) if i in self.E else set()
        return t
    def add(self, rule, fw, cat, title, impact, likelihood, evidence, affected, path, owasp, why, fix, goal="", tags=(), notes=None):
        bump = 1 if (SENSITIVE & set(tags)) and impact < 5 else 0
        affected = [a for a in affected if a]; path = [p for p in path if p]
        imp = min(5, impact + bump); likelihood = max(1, min(5, likelihood)); risk = imp * likelihood
        self.n += 1
        self.out.append({"id": f"T{self.n}", "rule": rule, "framework": fw, "category": cat, "title": title, "severity": severity(risk), "risk": risk,
                         "factors": {"impact": imp, "likelihood": likelihood, "sensitive_data_bump": bump, **({"notes": notes} if notes else {})},
                         "owasp": owasp, "affected": list(dict.fromkeys(affected)), "attack_path": list(path), "goal": goal,
                         "evidence": evidence, "rationale": why, "mitigation": fix, "source": "rule"})

    # ---- signal-driven rules (grouped per type+file)
    def signal_rules(self):
        groups = {}
        for s in self.A["signals"]:
            if s["type"] in SIG_RULES: groups.setdefault((s["type"], s["file"]), []).append(s)
        for (typ, file), sigs in sorted(groups.items()):
            fw, cat, title, impact, owasp, why, fix, goal, needs_taint = SIG_RULES[typ]
            best = max(sigs, key=lambda s: (self.exposure(s["entries"]), s["tainted"]))
            L = self.exposure(best["entries"]); notes = []
            if needs_taint and not any(s["tainted"] for s in sigs): L -= 2; notes.append("no direct user-input flow proven; verify manually")
            if L == 4 and self.open_reg and best["entries"]: notes.append("authenticated route, but open self-registration exists")
            if typ in GLOBAL_L: L = GLOBAL_L[typ] if self.C.get(best["comp"], {}).get("kind") != "script" else 2
            tags = self.tags(best["entries"]) if typ in DATA_BUMP else set()
            path = list(best["path"])
            if typ in ("sqli", "nosqli"):
                ds = [f["to"] for f in self.A["flows"] if f["kind"] == "db" and f["from"] == best["comp"]]
                if ds and path[-1] not in ds: path = path[:-1] + [best["id"]] + ds[:1]
            affected = [best["comp"]] + best["entries"] + [s["id"] for s in sigs]
            self.add(f"SIG-{typ}", fw, cat, title + (f" ({len(sigs)} locations)" if len(sigs) > 1 else ""), impact, L,
                     [ev_sig(s) for s in sigs[:6]], [a for a in affected if a], path, owasp, why, fix, goal, tags, "; ".join(notes) or None)

    # ---- architecture / absence rules
    def arch_rules(self):
        A = self.A; F = A["flags"]; ents = A["entrypoints"]
        login = [e for e in ents if re.search(r"login|signin|authenticate|token", e["path"], re.I) and "POST" in e["method"]]
        pub_state = [e for e in ents if e["public"] and e["state_changing"] and not is_registration(e) and not re.search(r"login|signin|logout|forgot|reset|token|/sessions?/?$", e["path"], re.I)]
        if pub_state:
            self.add("ARC-no-authn", "STRIDE", "Spoofing", "State-changing endpoints without authentication", 3, 5, [ev_entry(e) for e in pub_state[:6]],
                     [e["id"] for e in pub_state] + [e["comp"] for e in pub_state if e["comp"]], [pub_state[0]["id"], pub_state[0]["comp"]], "A07:2021-Identification and Authentication Failures",
                     "These POST/PUT/DELETE routes show no auth middleware, decorator or session check.", "Require authentication (and authorisation) on every state-changing route.", "perform actions as an anonymous caller", self.tags([e["id"] for e in pub_state]))
        if login and not F["rate_limit"]["present"]:
            self.add("ARC-login-bruteforce", "STRIDE", "Spoofing", "Login endpoint without brute-force protection", 3, 4, [ev_entry(login[0]), ev_absent(A, "rate_limit")],
                     [e["id"] for e in login] + [login[0]["comp"]], [login[0]["id"], login[0]["comp"]], "A07:2021-Identification and Authentication Failures",
                     "Credential-guessing is possible because no rate limiting / lockout control exists in the code.", "Add rate limiting, account lockout/back-off and MFA.", "guess or stuff credentials")
        sess = any(a["mechanism"] in ("session", "session-login") for a in A["auth"])
        authed_state = [e for e in ents if (not e["public"]) and e["state_changing"]]
        if sess and authed_state and not F["csrf"]["present"]:
            self.add("ARC-no-csrf", "STRIDE", "Tampering", "No CSRF protection on cookie-authenticated state-changing routes", 3, 4, [ev_entry(authed_state[0]), ev_absent(A, "csrf")],
                     [e["id"] for e in authed_state[:8]], [authed_state[0]["id"], authed_state[0]["comp"]], "A01:2021-Broken Access Control",
                     "Session cookies authenticate these routes and no CSRF token middleware is present.", "Add CSRF tokens (csurf/Flask-WTF) and SameSite cookies.", "make victims' browsers perform actions", self.tags([e["id"] for e in authed_state]))
        if not F["logging"]["present"] and (login or pub_state or authed_state):
            first = (login or pub_state or authed_state)[0]
            self.add("ARC-no-audit-log", "STRIDE", "Repudiation", "No audit logging for authentication and state changes", 3, 3, [ev_entry(first), ev_absent(A, "logging")],
                     [first["id"]], [first["id"], first["comp"]], "A09:2021-Security Logging and Monitoring Failures",
                     "No logging framework is used, so security-relevant actions cannot be attributed or investigated.", "Add structured audit logs for logins, privilege changes and data modifications.", "act without leaving a trace")
        sens_ents = [e for e in ents if {"credentials", "pii", "financial", "health"} & set(e["data"])]
        if not F["tls"]["present"] and sens_ents:
            e0 = sens_ents[0]; tg = {t for e in sens_ents for t in e["data"]}
            self.add("ARC-no-tls", "STRIDE", "Information Disclosure", "Application serves sensitive data over plain HTTP", 4, 3, [ev_absent(A, "tls"), ev_entry(e0)],
                     [e["id"] for e in sens_ents[:8]], [A["boundaries"][0]["id"], e0["id"]], "A02:2021-Cryptographic Failures",
                     "No TLS configuration was found while routes handle credentials/personal data. (TLS may be terminated upstream - verify.)", "Serve over HTTPS / enforce HSTS or document TLS termination.", "sniff credentials and personal data", tg, "TLS termination at a proxy would lower this")
            if self.personal:
                self.add("LIN-data-disclosure-transport", "LINDDUN", "Data Disclosure", "Personal data and credentials exposed in transit (no TLS in code)", 4, 3, [ev_absent(A, "tls"), ev_entry(e0)],
                         [e["id"] for e in sens_ents[:8]], [A["boundaries"][0]["id"], e0["id"]], "A02:2021-Cryptographic Failures",
                         "Personal data flows to clients without transport encryption configured in the application.", "Enforce TLS for all personal-data routes.", "intercept personal data", tg)
        if not F["sec_headers"]["present"] and ents:
            self.add("ARC-no-headers", "STRIDE", "Information Disclosure", "No security headers middleware", 2, 2, [ev_absent(A, "sec_headers")], [ents[0]["id"]], [ents[0]["id"]], "A05:2021-Security Misconfiguration",
                     "No helmet/CSP/HSTS configuration found, leaving browser protections at defaults.", "Add helmet (or equivalent) with CSP, HSTS and frame protections.", "clickjacking / content sniffing")
        pub = [e for e in ents if e["public"]]
        if pub and not F["rate_limit"]["present"]:
            self.add("ARC-no-ratelimit", "STRIDE", "Denial of Service", "No rate limiting on public endpoints", 3, 3, [ev_absent(A, "rate_limit"), ev_entry(pub[0])],
                     [e["id"] for e in pub[:8]], [pub[0]["id"], pub[0]["comp"]], "A04:2021-Insecure Design", "Unauthenticated callers can issue unlimited requests.", "Add global and per-route rate limits.", "exhaust resources")
        adm = [e for e in ents if re.search(r"admin", e["path"], re.I) and (e["public"] or not e["authz"])]
        if adm:
            self.add("ARC-admin-authz", "STRIDE", "Elevation of Privilege", "Admin routes without role-based authorisation", 5, 5 if any(e["public"] for e in adm) else 3, [ev_entry(e) for e in adm[:4]],
                     [e["id"] for e in adm], [adm[0]["id"], adm[0]["comp"]], "A01:2021-Broken Access Control", "Admin-style routes show no role/permission check.", "Enforce role checks server-side on every admin route.", "gain administrative functions", self.tags([e["id"] for e in adm]))
        db_by_entry = lambda eid: [s for s in A["signals"] if s["type"] == "db-access" and eid in s["entries"]]
        idor = [e for e in ents if e["id_param"] and not e["public"] and not e["authz"] and db_by_entry(e["id"])]
        if idor:
            e0 = idor[0]; s0 = db_by_entry(e0["id"])[0]
            self.add("ARC-idor", "STRIDE", "Elevation of Privilege", "Possible insecure direct object reference (candidate)", 4, 3, [ev_entry(e0), ev_sig(s0)],
                     [e["id"] for e in idor] + [e0["comp"]], list(s0["path"]), "A01:2021-Broken Access Control",
                     "An object id from the URL reaches a datastore query and no ownership/role comparison was detected.", "Verify the caller owns the requested object on every access.", "read other users' records", self.tags([e["id"] for e in idor]), "heuristic: confirm no check exists upstream")
        vp = [p for p in A["packages"] if p["vulns"]]
        if vp:
            self.add("DEP-known-vulns", "STRIDE", "Elevation of Privilege", f"Dependencies with known vulnerabilities ({len(vp)})", 3, 3,
                     [{"kind": "pkg", "id": "APP", "name": p["name"], "file": p["file"]} for p in vp[:5]], [], [], "A06:2021-Vulnerable and Outdated Components",
                     "OSV.dev reports advisories for: " + ", ".join(f"{p['name']} ({p['vulns'][0]})" for p in vp[:5]), "Upgrade to patched versions; add dependency scanning to CI.", "exploit a known CVE in a library")
        # ---- LINDDUN
        if not self.personal: return
        ident = [e for e in ents if "GET" in e["method"] and e["id_param"] and "identifier" in e["data"]]
        if ident:
            self.add("LIN-identifying-url", "LINDDUN", "Identifying", "Person identifiers carried in URLs", 2, 3, [ev_entry(ident[0])], [e["id"] for e in ident], [ident[0]["id"], ident[0]["comp"]], "A01:2021-Broken Access Control",
                     "User identifiers in URL paths leak via logs, browser history and Referer headers and make profiles linkable.", "Derive the subject from the session; avoid identifiers in URLs.", "identify/track individuals")
        if A["tracking_libs"]:
            self.add("LIN-linking-tracking", "LINDDUN", "Linking", "Third-party analytics/tracking libraries can link user activity", 2, 3, [{"kind": "pkg", "id": "APP", "name": n, "file": next((p["file"] for p in A["packages"] if p["name"] == n), "")} for n in A["tracking_libs"][:3]], [], [], "A05:2021-Security Misconfiguration",
                     "Tracking SDKs correlate behaviour across sessions or sites.", "Minimise/anonymise events and obtain consent.", "link activity to individuals")
        for x in A["externals"]:
            if PERSONAL & set(x["data"]):
                s = next((s for s in A["signals"] if s.get("xid") == x["id"]), None)
                if s: self.add("LIN-external-sharing", "LINDDUN", "Data Disclosure", "Personal data sent to external service", 3, self.exposure(s["entries"]), [ev_sig(s)], [x["id"], s["comp"]] + s["entries"], list(s["path"]), "A04:2021-Insecure Design",
                                "A handler that processes personal data also calls an external service.", "Verify what is transmitted; minimise and document the processor.", "personal data leaves your control", set(x["data"]))
        wr = [s for s in A["signals"] if s["type"] == "db-access" and s["rw"] == "write" and "credentials" in s["tags"]]
        if wr and not F["pwd_hash"]["present"]:
            self.add("LIN-plaintext-credentials", "LINDDUN", "Data Disclosure", "Credentials written to datastore with no password-hashing library", 5, max(3, self.exposure(wr[0]["entries"])), [ev_sig(wr[0]), ev_absent(A, "pwd_hash")], [wr[0]["comp"]] + wr[0]["entries"], list(wr[0]["path"]), "A02:2021-Cryptographic Failures",
                     "Credential fields are persisted and no bcrypt/argon2/scrypt usage exists.", "Hash with bcrypt/argon2 and a per-user salt.", "steal usable passwords from the datastore", {"credentials"})
        pii_in = [e for e in ents if e["state_changing"] and "pii" in e["data"]]
        if pii_in and not F["privacy_notice"]["present"]:
            self.add("LIN-unawareness", "LINDDUN", "Unawareness", "Personal data collected without any privacy notice or consent mechanism", 2, 2, [ev_entry(pii_in[0]), ev_absent(A, "privacy_notice")], [e["id"] for e in pii_in], [pii_in[0]["id"], pii_in[0]["comp"]], "A04:2021-Insecure Design",
                     "Routes collect personal data but neither code nor templates mention privacy/consent.", "Provide a privacy notice and record consent where required.", "users unaware of processing")
        del_ent = [e for e in ents if "DELETE" in e["method"] and re.search(r"user|account|profile|member", e["path"], re.I)]
        if "pii" in A["app_data"] and not del_ent and not F["erasure"]["present"]:
            self.add("LIN-noncompliance-erasure", "LINDDUN", "Non-compliance", "No data-erasure / account-deletion capability found", 2, 2, [ev_absent(A, "erasure")], [], [], "A04:2021-Insecure Design",
                     "Personal data is stored but no route or code supports deletion requests.", "Add account deletion / data erasure and retention limits.", "unable to honour erasure requests")

def run_rules(A):
    e = Engine(A); e.signal_rules(); e.arch_rules()
    order = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3}
    out = sorted(e.out, key=lambda t: (order[t["severity"]], -t["risk"]))
    old2new = {t["id"]: f"T{i+1}" for i, t in enumerate(out)}
    for t in out: t["id"] = old2new[t["id"]]
    return out

def attack_paths(A, findings):
    E = {e["id"]: e for e in A["entrypoints"]}; seen = {}; order = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3}
    for t in findings:
        p = tuple(t["attack_path"])
        if len(p) < 2 or p[0] not in E: continue
        ap = seen.setdefault(p, {"entry": p[0], "path": list(p), "requires": "no authentication" if E[p[0]]["public"] else "a logged-in user",
                                 "goal": t["goal"] or t["title"], "findings": [], "risk": 0, "severity": "Low"})
        ap["findings"].append(t["id"])
        if t["risk"] > ap["risk"]: ap["risk"], ap["severity"], ap["goal"] = t["risk"], t["severity"], t["goal"] or t["title"]
    aps = sorted(seen.values(), key=lambda a: (order[a["severity"]], -a["risk"], len(a["path"])))
    for i, a in enumerate(aps): a["id"] = f"AP{i+1}"
    return aps
