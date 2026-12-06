"""
Teacher labels for fine-tuning: expert threat patterns over the architecture graph that the rule engine
(threats.py) does NOT implement. The fine-tuned model learns to propose these as `additional_threats`,
so it adds coverage instead of re-stating rule findings.

Every pattern only uses facts that are visible in the compact text the model receives (graph.compact),
and cites only ids that appear there, so each label is answerable from the prompt and passes llm.enrich().
Severity is capped at High, as enrich() requires.
"""
import re

SENS = {"credentials", "financial", "health"}
PERSONAL = {"pii", "identifier", "credentials", "financial", "health"}
AUTHN_PATH = re.compile(r"login|signin|signup|register|logout|forgot|reset|token|auth", re.I)
PRIV_PATH = re.compile(r"role|permission|setting|config|price|balance|transfer|benefit|password|email|account|user|member|manage|approve|refund|withdraw", re.I)
HIGH_PRIV = re.compile(r"role|permission|balance|transfer|benefit|refund|withdraw|approve|price", re.I)

def _db_of(A, comp):
    return [f["to"] for f in A["flows"] if f["kind"] == "db" and f["from"] == comp]

def _writes(A, comp):
    return [f["to"] for f in A["flows"] if f["kind"] == "db" and f["from"] == comp and "write" in f.get("rw", [])]

def threat(title, fw, cat, sev, affected, path, evidence, why, fix, pattern):
    return {"title": title, "framework": fw, "category": cat, "severity": sev, "affected": [a for a in affected if a],
            "attack_path": [p for p in path if p], "evidence": [e for e in evidence if e], "rationale": why, "mitigation": fix, "_pattern": pattern}

def label(A, findings):
    """Returns up to 5 additional threats (dicts in the llm.enrich schema plus a private `_pattern` key)."""
    F = A["flags"]; ents = [e for e in A["entrypoints"] if e["comp"]]; out = []

    # 1. sensitive data readable without authentication
    pub_read = [e for e in ents if e["public"] and "GET" in e["method"] and (SENS | {"pii"}) & set(e["data"]) and not AUTHN_PATH.search(e["path"])]
    if pub_read:
        e = pub_read[0]; d = _db_of(A, e["comp"])
        sev = "High" if SENS & set(e["data"]) else "Medium"
        out.append(threat(f"Unauthenticated read of personal data via {e['method']} {e['path']}", "LINDDUN", "Data Disclosure", sev,
                          [x["id"] for x in pub_read[:4]] + [e["comp"]], [e["id"], e["comp"]] + d[:1], [e["id"]],
                          f"{e['path']} handles {', '.join(sorted(set(e['data']) & (SENS | {'pii'})))} data and has no authentication, so anyone can retrieve it.",
                          "Require authentication and return only the caller's own records; minimise fields in responses.", "unauth-sensitive-read"))

    # 2. missing function-level authorisation on privileged state changes (non-admin paths; IDOR/admin are rule-covered)
    fl = [e for e in ents if not e["public"] and e["state_changing"] and not e["authz"] and not e["id_param"]
          and PRIV_PATH.search(e["path"]) and not re.search(r"admin", e["path"], re.I) and not AUTHN_PATH.search(e["path"])]
    if fl:
        e = fl[0]; hi = any(HIGH_PRIV.search(x["path"]) for x in fl)
        out.append(threat(f"Missing function-level authorisation on {e['method']} {e['path']}", "STRIDE", "Elevation of Privilege", "High" if hi else "Medium",
                          [x["id"] for x in fl[:4]] + [e["comp"]], [e["id"], e["comp"]] + _writes(A, e["comp"])[:1], [x["id"] for x in fl[:3]],
                          "Any logged-in user can call these privileged state-changing routes; no role or ownership check was found.",
                          "Check the caller's role/ownership server-side before the action, deny by default.", "missing-function-authz"))

    # 3. mass assignment: request body written to the datastore without a validation layer
    if not F["validation"]["present"]:
        ma = [e for e in ents if e["state_changing"] and "body" in e["inputs"] and _writes(A, e["comp"]) and not AUTHN_PATH.search(e["path"])]
        if ma:
            e = ma[0]; d = _writes(A, e["comp"])[0]
            out.append(threat(f"Mass assignment: request body stored without schema validation ({e['method']} {e['path']})", "STRIDE", "Tampering", "Medium",
                              [x["id"] for x in ma[:4]] + [e["comp"], d], [e["id"], e["comp"], d], [e["id"]],
                              "The request body reaches a datastore write and no validation library is used, so callers can set fields they should not control (e.g. role, balance, owner).",
                              "Validate bodies against an explicit schema and copy only allow-listed fields.", "mass-assignment"))

    # 4. outbound calls over plain HTTP
    for x in A["externals"]:
        if x["plaintext"]:
            src = next((f for f in A["flows"] if f["kind"] == "http" and f["to"] == x["id"]), None)
            if src:
                pers = PERSONAL & set(x["data"])
                out.append(threat(f"Outbound call to {x['host']} over plain HTTP", "STRIDE", "Information Disclosure", "High" if pers else "Medium",
                                  [x["id"], src["from"]], [src["from"], x["id"]], [src["id"]],
                                  "Requests to this service are unencrypted, so data and credentials in them can be read or altered in transit." + (" Personal data is involved." if pers else ""),
                                  "Use https:// endpoints and verify certificates.", "plaintext-outbound"))
                break

    # 5. file upload without validation
    if not F["validation"]["present"]:
        up = [e for e in ents if "files" in e["inputs"]]
        if up:
            e = up[0]
            out.append(threat(f"Unrestricted file upload on {e['method']} {e['path']}", "STRIDE", "Tampering", "High" if e["public"] else "Medium",
                              [x["id"] for x in up[:4]] + [e["comp"]], [e["id"], e["comp"]], [e["id"]],
                              "Uploaded files are accepted with no evident type/size/content validation, enabling malicious or oversized uploads.",
                              "Enforce size limits, allow-list types by content, store outside the web root with generated names, scan uploads.", "unrestricted-upload"))

    # 6. account-recovery abuse (no rate limiting on public reset routes)
    if not F["rate_limit"]["present"]:
        rec = [e for e in ents if e["public"] and "POST" in e["method"] and re.search(r"forgot|reset|recover", e["path"], re.I)]
        if rec:
            e = rec[0]
            out.append(threat(f"Account-recovery endpoint can be abused ({e['path']})", "STRIDE", "Spoofing", "Medium",
                              [x["id"] for x in rec] + [e["comp"]], [e["id"], e["comp"]], [e["id"]],
                              "Password-reset requests are unauthenticated and unthrottled, allowing token guessing, account takeover attempts and mail flooding.",
                              "Rate-limit per account and IP, use long single-use expiring tokens, and send uniform responses.", "recovery-abuse"))

    # 7. automated account creation
    if not F["rate_limit"]["present"]:
        reg = [e for e in ents if e["public"] and "POST" in e["method"] and re.search(r"signup|register|sign-up", e["path"], re.I)]
        if reg:
            e = reg[0]
            out.append(threat(f"Automated/fake account creation via {e['path']}", "STRIDE", "Spoofing", "Medium",
                              [e["id"], e["comp"]], [e["id"], e["comp"]], [e["id"]],
                              "Open self-registration with no rate limiting or bot protection lets attackers mass-create accounts, which also lowers the barrier for every 'logged-in user' attack path.",
                              "Add rate limiting, CAPTCHA/email verification and monitoring of sign-up bursts.", "automated-signup"))

    # 8. JWT without revocation
    jwt = [a for a in A["auth"] if a["mechanism"] == "jwt"]
    if jwt and not any(re.search(r"logout|revoke|signout", e["path"], re.I) for e in ents):
        out.append(threat("Issued JWTs cannot be revoked (no logout/revocation route)", "STRIDE", "Spoofing", "Medium",
                          [jwt[0]["id"]], [jwt[0]["id"]], [jwt[0]["id"]],
                          "Tokens stay valid until expiry even after logout or compromise because there is no revocation mechanism.",
                          "Use short-lived access tokens with refresh rotation and a server-side deny-list on logout.", "jwt-no-revocation"))

    # 9. credentials / secrets in query strings
    q = [e for e in ents if "GET" in e["method"] and "query" in e["inputs"] and {"credentials", "secret"} & set(e["data"])]
    if q:
        e = q[0]
        out.append(threat(f"Secrets or credentials passed in the URL query ({e['path']})", "LINDDUN", "Data Disclosure", "Medium",
                          [x["id"] for x in q[:4]] + [e["comp"]], [e["id"], e["comp"]], [e["id"]],
                          "Query strings are stored in browser history, proxy and server logs and leak via Referer headers.",
                          "Send credentials/tokens in the request body or headers over TLS.", "secret-in-query"))

    # 10. personal identifiers shared with several external parties (linkability)
    ext_id = [x for x in A["externals"] if "identifier" in x["data"]]
    if len(ext_id) >= 2:
        srcs = [f for f in A["flows"] if f["kind"] == "http" and f["to"] in {x["id"] for x in ext_id}]
        out.append(threat("User identifiers shared with multiple external services", "LINDDUN", "Linking", "Low",
                          [x["id"] for x in ext_id], [srcs[0]["from"], ext_id[0]["id"]] if srcs else [ext_id[0]["id"]], [f["id"] for f in srcs[:3]] or [ext_id[0]["id"]],
                          "The same user identifiers reach several third parties, which lets them link a person's activity across services.",
                          "Pseudonymise identifiers per processor and share only what each service needs.", "linking-externals"))

    rank = {"High": 0, "Medium": 1, "Low": 2}
    out.sort(key=lambda t: rank[t["severity"]])
    return out[:5]

def notes(A, findings, k=4):
    """Short why/fix notes for the top-k rule findings, grounded in the entry/sink the finding cites."""
    E = {e["id"]: e for e in A["entrypoints"]}; S = {s["id"]: s for s in A["signals"]}; out = []
    for t in findings[:k]:
        ent = next((E[i] for i in t["attack_path"] + t["affected"] if i in E), None)
        sig = next((S[e["id"]] for e in t["evidence"] if e["id"] in S), None)
        where = f" through {ent['method']} {ent['path']}" if ent else ""
        if ent: who = "an unauthenticated caller" if ent["public"] else "any logged-in user"
        else: who = "anyone with access to the code or deployment"
        goal = t.get("goal") or "abuse this weakness"
        at = f" ({sig['file']}:{sig['line']})" if sig else ""
        why = f"{who[0].upper() + who[1:]} could {goal}{where}{at}."
        fix = t["mitigation"].split(". ")[0].rstrip(".") + "."
        out.append({"id": t["id"], "why": why, "fix": fix})
    return out

def strip_private(threats):
    return [{k: v for k, v in t.items() if not k.startswith("_")} for t in threats]
