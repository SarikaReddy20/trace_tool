"""
Objective 1 (part 2): turn raw extraction into a security-aware architecture graph (JSON) and a
token-efficient compact representation for LLM analysis.

ID scheme (used everywhere downstream so findings can be validated against it):
  C component, D datastore, X external service, A auth mechanism, E entrypoint (API),
  F flow, S security signal (carries file:line evidence), P package, B trust boundary
"""
import os, re, collections
from .extractor import DB_LIBS, AUTH_LIBS, HARDEN, TRACKING_LIBS, tags_of

def tok(text): return -(-len(text) // 4)        # ~4 chars/token (approximation; no tokenizer download needed)

FLAG_PATTERNS = {
    "rate_limit": r"rate.?limit|throttl|slow.?down|brute.?force|flask_limiter",
    "csrf": r"csrf|xsrf|csurf|lusca",
    "sec_headers": r"helmet|x-frame-options|content-security-policy|strict-transport-security",
    "logging": r"winston|morgan|bunyan|pino|log4js|logging\.(info|warning|error|getLogger|basicConfig)|loguru|structlog|\blogger\.",
    "tls": r"https\.createServer|require\(['\"]https['\"]\)|from ['\"]https['\"]|ssl_context|ssl\.create_default_context|tls\.createServer|\bssl\b",
    "pwd_hash": r"bcrypt|argon2|scrypt|pbkdf2|passlib|generate_password_hash|hashlib|createHash|\bmd5\b|sha\d+",  # detection regex, not a credential  # nosec B105
    "privacy_notice": r"privacy|consent|gdpr|data.protection|cookie.policy",
    "erasure": r"delete.?account|erase|right.to.be.forgotten|remove.?account|deactivate|close.?account",
}

def bfs_reach(ex, h, depth=4):
    seen = {h.idx: [h.idx]}; q = [(h, 0)]
    while q:
        f, d = q.pop(0)
        if d >= depth: continue
        for g, _ in ex.edges.get(f.idx, []):
            if g.idx not in seen: seen[g.idx] = seen[f.idx] + [g.idx]; q.append((g, d + 1))
    return seen

def build_arch(ex, osv=None):
    funcs = ex.funcs; A = {"repo": ex.name, "languages": sorted({f.lang for f in ex.files})}
    # ---- reachability per route
    routes = [r for r in ex.routes]
    for r in routes: r["reach"] = bfs_reach(ex, r["handler"]) if r.get("handler") else {}
    # ---- components (files that matter)
    files = {}
    for r in routes:
        if r.get("handler"): files.setdefault(r["handler"].file, set()).add("handler")
    for s in ex.signals: files.setdefault(s["file"], set()).add(s["type"])
    for r in routes:
        for fid in r["reach"]: files.setdefault(funcs[fid].file, set())
    reached_files = {funcs[i].file for r in routes for i in r['reach']}
    comp_id, comps = {}, []
    for fn in sorted(files):
        cid = f"C{len(comps)+1}"; comp_id[fn] = cid; sf = ex.fileset[fn]
        reached = fn in reached_files
        kind = "handler" if "handler" in files[fn] else ("data-access" if "db-access" in files[fn] else "module") if reached else "script"
        comps.append({"id": cid, "name": os.path.splitext(fn)[0], "file": fn, "kind": kind, "lang": sf.lang, "loc": len(sf.lines)})
    A["components"] = comps
    # ---- datastores
    repo_db_types = []
    for imps in ex.imports.values():
        for l in sorted(imps):
            if l in DB_LIBS and DB_LIBS[l] not in repo_db_types: repo_db_types.append(DB_LIBS[l])
    stores = {}
    def store_for(sig):
        own = [DB_LIBS[l] for l in sorted(ex.imports.get(sig["file"], ())) if l in DB_LIBS]
        t = own[0] if own else (repo_db_types[0] if repo_db_types else "unknown-db")
        if t not in stores: stores[t] = {"id": f"D{len(stores)+1}", "type": t, "tables": set(), "data": set(), "rw": set()}
        return stores[t]
    for s in ex.signals:
        if s["type"] == "db-access":
            d = store_for(s); d["tables"].add(s["table"]); d["data"].update(s["tags"]); d["rw"].add(s["rw"]); s["dsid"] = d["id"]
    for t in repo_db_types:
        if t not in stores: stores[t] = {"id": f"D{len(stores)+1}", "type": t, "tables": set(), "data": set(), "rw": set()}
    A["datastores"] = [{**d, "tables": sorted(d["tables"]), "data": sorted(d["data"]), "rw": sorted(d["rw"])} for d in stores.values()]
    # ---- external services
    ext = {}
    for s in ex.signals:
        if s["type"] == "http-out":
            k = (s["host"], s["lib"])
            if k not in ext: ext[k] = {"id": f"X{len(ext)+1}", "host": s["host"], "lib": s["lib"], "plaintext": False, "data": set()}
            ext[k]["plaintext"] |= s["plaintext"]; ext[k]["data"].update(s["tags"]); s["xid"] = ext[k]["id"]
    A["externals"] = [{**x, "data": sorted(x["data"])} for x in ext.values()]
    # ---- auth mechanisms
    allimps = set().union(*ex.imports.values()) if ex.imports else set()
    mech = collections.OrderedDict()
    for l in sorted(allimps):
        k = "passport" if l.startswith("passport") else AUTH_LIBS.get(l)
        if k: mech.setdefault(k, []).append(l)
    A["auth"] = [{"id": f"A{i+1}", "mechanism": k, "libs": v} for i, (k, v) in enumerate(mech.items())]
    # ---- entrypoints
    ents = []
    for r in routes:
        h = r.get("handler"); reach_text = " ".join(funcs[i].text() for i in r["reach"]) if h else ""
        inputs = [k for k, p in (("body", r"req\.body|request\.(form|json|get_json|data)"), ("query", r"req\.query|request\.args|request\.GET"),
                                 ("params", r"req\.params|view_args|<\w+(:\w+)?>"), ("cookies", r"req\.cookies|request\.cookies"),
                                 ("headers", r"req\.headers|request\.headers"), ("files", r"req\.files?\b|request\.files")) if re.search(p, reach_text + " " + r["path"])]
        tags = tags_of(reach_text)
        e = {"id": f"E{len(ents)+1}", "method": r["method"], "path": r["path"], "file": r["file"], "line": r["line"],
             "snippet": r["snippet"], "handler": h.name if h else None, "comp": comp_id.get(h.file) if h else None,
             "auth": r["auth"], "authz": r["authz"], "public": r["auth"] == ["none"], "inputs": inputs, "data": sorted(tags),
             "state_changing": bool(set(r["method"].split(",")) & {"POST", "PUT", "DELETE", "PATCH"}),
             "id_param": bool(re.search(r"[:<{]\w*id\b", r["path"], re.I))}
        r["eid"] = e["id"]; ents.append(e)
    A["entrypoints"] = ents
    # ---- signals (S ids) + reachability + paths
    sigs = sorted([s for s in ex.signals if s["type"] not in ("db-access", "http-out")], key=lambda s: (s["type"], s["file"], s["line"]))
    allsigs = sigs + [s for s in ex.signals if s["type"] in ("db-access", "http-out")]
    for i, s in enumerate(allsigs): s["id"] = f"S{i+1}"; s["comp"] = comp_id.get(s["file"])
    for s in allsigs:
        cands = []
        for r in routes:
            if s["fid"] in r["reach"]:
                chain = [funcs[i] for i in r["reach"][s["fid"]]]; cs = []
                for g in chain:
                    c = comp_id.get(g.file)
                    if c and (not cs or cs[-1] != c): cs.append(c)
                cands.append((0 if r["auth"] == ["none"] else 1, len(chain), r["eid"], cs))
        cands.sort(key=lambda x: x[:3])
        s["entries"] = sorted({c[2] for c in cands}, key=lambda x: int(x[1:]))
        tail = [s.get("dsid") or s.get("xid") or s["id"]] if s["type"] in ("db-access", "http-out") else [s["id"]]
        s["path"] = ([cands[0][2]] + cands[0][3] + tail) if cands else tail
    A["signals"] = allsigs
    # ---- flows
    flows = []; seenf = set()
    def flow(a, b, **kw):
        if (a, b) in seenf: return
        seenf.add((a, b)); flows.append({"id": f"F{len(flows)+1}", "from": a, "to": b, **kw})
    for e in ents:
        if e["comp"]: flow(e["id"], e["comp"], kind="entry")
    for r in routes:
        for fid, chain in r["reach"].items():
            if len(chain) > 1:
                a, b = comp_id.get(funcs[chain[-2]].file), comp_id.get(funcs[chain[-1]].file)
                if a and b and a != b: flow(a, b, kind="call")
    for s in allsigs:
        if s["type"] == "db-access" and s["comp"]:
            same = [f for f in flows if f["from"] == s["comp"] and f["to"] == s["dsid"]]
            if same: same[0]["rw"] = sorted(set(same[0].get("rw", [])) | {s["rw"]}); same[0]["data"] = sorted(set(same[0].get("data", [])) | set(s["tags"]))
            else: flow(s["comp"], s["dsid"], kind="db", rw=[s["rw"]], data=list(s["tags"]))
        elif s["type"] == "http-out" and s["comp"]: flow(s["comp"], s["xid"], kind="http", plaintext=s["plaintext"], data=list(s["tags"]))
    A["flows"] = flows
    # ---- app-level flags (with the regex used, so the validator can re-check absence claims)
    flags = {}
    for k, pat in FLAG_PATTERNS.items():
        flags[k] = {"present": bool(re.search(pat, ex.repo_text if k in ("privacy_notice", "erasure") else ex.code_text, re.I)), "pattern": pat, "scope": "repo" if k in ("privacy_notice", "erasure") else "code"}
    flags["cors"] = {"present": "cors" in allimps or "flask_cors" in allimps, "pattern": "cors"}
    flags["validation"] = {"present": any(HARDEN.get(l) == "validation" for l in allimps), "pattern": "joi|validator|ajv|marshmallow|pydantic"}
    A["flags"] = flags
    A["tracking_libs"] = sorted(l for l in allimps | {p["name"] for p in ex.pkgs} if l in TRACKING_LIBS)
    # ---- packages
    pk = []
    for p in ex.pkgs:
        v = (osv or {}).get(p["name"]) or []
        pk.append({**p, "vulns": v})
    A["packages"] = pk
    A["boundaries"] = [{"id": "B1", "between": "internet | entrypoints", "public_entries": sum(1 for e in ents if e["public"]), "total": len(ents)}]
    if stores: A["boundaries"].append({"id": f"B{len(A['boundaries'])+1}", "between": "application | datastores", "ids": [d["id"] for d in A["datastores"]]})
    if ext: A["boundaries"].append({"id": f"B{len(A['boundaries'])+1}", "between": "application | external services", "ids": [x["id"] for x in A["externals"]]})
    A["app_data"] = sorted({t for e in ents for t in e["data"]} | {t for d in A["datastores"] for t in d["data"]})
    A["stats"] = {"files": len(ex.files), "functions": len(funcs), "entrypoints": len(ents), "signals": len(sigs),
                  "source_bytes": ex.raw_bytes, "raw_tokens_est": tok("x" * ex.raw_bytes)}
    return A

def compact(A):
    L = []; fl = A["flags"]; yn = lambda k: "yes" if fl[k]["present"] else "no"
    L.append(f"REPO {A['repo']} lang={','.join(A['languages'])} files={A['stats']['files']} funcs={A['stats']['functions']}")
    L.append("APP " + " ".join(f"{k}={yn(k)}" for k in ("tls", "logging", "rate_limit", "csrf", "sec_headers", "cors", "validation", "pwd_hash")) + f" data={','.join(A['app_data']) or '-'}")
    L.append("COMPONENTS")
    for c in A["components"]: L.append(f"{c['id']} {c['name']} type={c['kind']}")
    for d in A["datastores"]: L.append(f"{d['id']} {d['type']} tables={','.join(d['tables']) or '-'} data={','.join(d['data']) or '-'}")
    for x in A["externals"]: L.append(f"{x['id']} ext {x['host']} via={x['lib']} plaintext={'yes' if x['plaintext'] else 'no'}")
    if A["auth"]: L.append("AUTH"); [L.append(f"{a['id']} {a['mechanism']} libs={','.join(a['libs'])}") for a in A["auth"]]
    L.append("ENTRYPOINTS")
    for e in A["entrypoints"]:
        sg = [s["id"] for s in A["signals"] if e["id"] in s["entries"] and s["type"] not in ("db-access", "http-out")]
        L.append(f"{e['id']} {e['method']} {e['path']} -> {e['comp'] or '?'} auth={'+'.join(e['auth'])} authz={'y' if e['authz'] else 'n'} in={','.join(e['inputs']) or '-'} data={','.join(e['data']) or '-'}" + (f" sig={','.join(sg)}" if sg else ""))
    L.append("FLOWS")
    for f in A["flows"]:
        extra = (" rw=" + "/".join(f["rw"]) if f.get("rw") else "") + (" plaintext" if f.get("plaintext") else "")
        L.append(f"{f['id']} {f['from']}>{f['to']} {f['kind']}{extra}")
    L.append("SIGNALS")
    for s in A["signals"]:
        if s["type"] in ("db-access", "http-out"): continue
        L.append(f"{s['id']} {s['type']} {s['comp'] or '-'} {s['file']}:{s['line']}{' tainted' if s['tainted'] else ''} reach={','.join(s['entries']) or '-'} `{s['snippet'][:50]}`")
    keyp = [p for p in A["packages"] if p["name"] in AUTH_LIBS or p["name"] in DB_LIBS or p["vulns"]]
    L.append(f"PACKAGES total={len(A['packages'])} " + " ".join(f"P{i+1}:{p['name']}@{p['version']}" + (f"!{','.join(p['vulns'][:2])}" if p["vulns"] else "") for i, p in enumerate(keyp[:12])))
    L.append("BOUNDARIES")
    for b in A["boundaries"]: L.append(f"{b['id']} {b['between']}")
    return "\n".join(L)

def arch_ids(compact_text): return set(re.findall(r"^([A-Z]\d+)\b", compact_text, flags=re.M))

def arch_all_ids(A):
    ids = {"APP"}
    for k in ("components", "datastores", "externals", "auth", "entrypoints", "flows", "signals", "boundaries"):
        ids |= {x["id"] for x in A.get(k, [])}
    return ids
