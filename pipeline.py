"""The TRACE pipeline as a function, shared by the CLI, the web UI and the evaluation harness:
extract -> architecture graph -> compact text -> rules -> (LLM) -> validation -> (reviewer feedback) -> attack paths."""
import json, os, time
from .extractor import extract
from .graph import build_arch, compact, tok
from .threats import run_rules, attack_paths
from .validate import validate, apply_feedback
from .llm import LLM, enrich
from .report import write_report
from .sarif import to_sarif

ORDER = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3}

def run(repo, llm="none", model=None, host=None, osv=False, osv_db=None, feedback=None, llm_timeout=None):
    """Analyses `repo` and returns {"arch", "compact", "findings", "attack_paths", "validation", "llm", "metrics", "feedback"}.
    `feedback` is a path to a reviewer-feedback JSON file or an already-loaded dict."""
    t0 = time.time(); ex = extract(repo)
    vulns = None
    if osv:
        from .osv import lookup; vulns = lookup(ex.pkgs, osv_db)
    A = build_arch(ex, vulns); ctext = compact(A); t1 = time.time()
    findings = run_rules(A)
    llm_stats = enrich(A, ctext, findings, LLM(llm, model, host, timeout=llm_timeout))
    vstats = validate(findings, A, repo, ctext)
    findings.sort(key=lambda t: (t["status"] == "rejected", ORDER[t["severity"]], -t["risk"]))
    for i, t in enumerate(findings): t["id"] = f"T{i + 1}"
    fbs = apply_feedback(findings, feedback) if feedback else None
    paths = attack_paths(A, [t for t in findings if t["status"] != "rejected"]); t2 = time.time()
    m = {"raw_tokens": A["stats"]["raw_tokens_est"], "compact_tokens": tok(ctext), "extract_s": round(t1 - t0, 2), "analyze_s": round(t2 - t1, 2)}
    m["reduction_pct"] = round(100 - 100 * m["compact_tokens"] / max(m["raw_tokens"], 1), 1)
    return {"arch": A, "compact": ctext, "findings": findings, "attack_paths": paths, "validation": vstats, "llm": llm_stats, "metrics": m, "feedback": fbs}

def run_source(source, ref=None, **kw):
    """Like run(), but `source` may also be a Git URL (cloned safely, see gitsrc.py); res["source"] records where the code came from."""
    from .gitsrc import resolve
    path, info = resolve(source, ref)
    res = run(path, **kw)
    res["source"] = info or {"path": os.path.abspath(path)}
    return res

def threats_doc(res):
    return {k: res.get(k) for k in ("source", "findings", "attack_paths", "validation", "llm", "metrics", "feedback")}

def write_outputs(res, out):
    """architecture.json, architecture.compact.txt, threats.json, threats.sarif, report.md"""
    os.makedirs(out, exist_ok=True)
    def j(name, obj):
        with open(os.path.join(out, name), "w", encoding="utf8") as f: json.dump(obj, f, indent=1, default=list)
    j("architecture.json", res["arch"])
    with open(os.path.join(out, "architecture.compact.txt"), "w", encoding="utf8") as f: f.write(res["compact"])
    j("threats.json", threats_doc(res))
    j("threats.sarif", to_sarif(res["arch"], res["findings"], res.get("source")))
    write_report(os.path.join(out, "report.md"), res["arch"], res["findings"], res["attack_paths"], res["metrics"], res["validation"], res["llm"], res.get("source"))

def summary_line(res):
    A, F, m, v = res["arch"], res["findings"], res["metrics"], res["validation"]
    sev = {s: sum(1 for t in F if t["severity"] == s and t["status"] != "rejected") for s in ORDER}
    src = res.get("source") or {}
    where = f" ({src['url']} @ {src['commit'][:10]})" if src.get("url") else ""
    return f"{A['repo']}{where}: {len(F)} findings {sev} | validation {v} | tokens {m['raw_tokens']}->{m['compact_tokens']} ({m['reduction_pct']}%) | {m['extract_s'] + m['analyze_s']:.2f}s"
