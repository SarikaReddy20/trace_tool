"""Objective 3: evaluates TRACE against baselines on the benchmark apps.

    python -m trace_tool.evaluation                                   # pattern baseline + TRACE rules (fast, offline)
    python -m trace_tool.evaluation --llm-models qwen2.5-coder:7b trace-qwen --raw-llm qwen2.5-coder:7b   # + LLM approaches (slow on CPU)

Approaches: pattern | semgrep (if installed) | raw-llm:<model> | trace | trace+llm:<model>
Repo groups (from --bench, default ../trace_bench):
  gold   : apps with hand-written gold labels (gold/*.json) -> precision, recall, F1, FDR, FPR, tokens, runtime
  clean  : apps not known to be vulnerable                  -> findings per app / per 1k LOC (upper bound on false alarms)
  other  : vulnerable apps without gold labels              -> finding counts, token reduction (generalisation check)
Results: results/latest.json, results/latest.md and a timestamped copy.
"""
import argparse, json, os, time, warnings
from .. import pipeline
from ..graph import tok
from . import metrics as M, baselines as B

HERE = os.path.dirname(os.path.abspath(__file__))
LLM_TIMEOUT = 3600   # seconds per LLM call: a 7B model on CPU can need 20+ minutes for a large prompt
CLEAN = ["flask-realworld-example-app", "microblog", "node-express-boilerplate", "node-express-mongoose-demo", "hackathon-starter"]
OTHER = ["vulpy", "vulnerable-node", "vuln-nodejs-app", "dvws-node"]

def run_approach(name, repo, osv):
    """-> (findings, info, arch or None)"""
    t0 = time.time()
    if name == "pattern":
        F = B.pattern_scan(repo); return F, {"seconds": round(time.time() - t0, 2), "llm_input_tokens": None}, None
    if name == "semgrep":
        F = B.semgrep_scan(repo); return F, {"seconds": round(time.time() - t0, 2), "llm_input_tokens": None}, None
    if name.startswith("raw-llm:"):
        F, st = B.raw_llm(repo, name.split(":", 1)[1], timeout=LLM_TIMEOUT); return F, {"seconds": round(time.time() - t0, 2), "llm_input_tokens": st["input_tokens"], "llm": st}, None
    if name == "trace" or name.startswith("trace+llm:"):
        model = name.split(":", 1)[1] if ":" in name else None
        res = pipeline.run(repo, "ollama" if model else "none", model, osv=osv, llm_timeout=LLM_TIMEOUT)
        info = {"seconds": round(time.time() - t0, 2), "llm_input_tokens": res["metrics"]["compact_tokens"], "raw_tokens": res["metrics"]["raw_tokens"],
                "reduction_pct": res["metrics"]["reduction_pct"], "validation": res["validation"]}
        if model: info["llm"] = res["llm"]
        return res["findings"], info, res["arch"]
    raise ValueError(f"unknown approach {name}")

def evaluate(bench, approaches, osv=True, repeat=1, clean=None, other=None, log=print):
    out = {"created": time.strftime("%Y-%m-%d %H:%M:%S"), "bench": bench, "approaches": approaches, "osv": osv, "gold": {}, "clean": {}, "other": {}, "summary": {}}
    for name in M.gold_repos():
        repo = os.path.join(bench, name)
        if not os.path.isdir(repo): log(f"[skip] {name}: not found under {bench}"); continue
        gold = M.load_gold(name); row = {"loc": B.loc(repo), "raw_tokens": tok_repo(repo)}
        for ap in approaches:
            F, info, A = run_approach(ap, repo, osv)
            if F is None: row[ap] = {"skipped": "not installed"}; continue
            sc = M.score(F, gold, A); sc.update(info)
            if repeat > 1:
                runs = [F] + [run_approach(ap, repo, osv)[0] for _ in range(repeat - 1)]
                sc["consistency"] = min(M.jaccard(runs[0], r) for r in runs[1:])
            row[ap] = sc
            err = (info.get("llm") or {}).get("error")
            log(f"[{name}] {ap}: P {sc['precision']} R {sc['recall']} F1 {sc['f1']} FPR {sc['fpr']} | {sc['findings']} findings, gold {sc['gold_found']}/{sc['gold']} | {info['seconds']}s"
                + (f" | LLM ERROR: {err}" if err else ""))
        out["gold"][name] = row
    for ap in approaches:
        rows = [r[ap] for r in out["gold"].values() if ap in r and "skipped" not in r[ap]]
        if rows:
            s = M.micro(rows); s["seconds"] = round(sum(r["seconds"] for r in rows), 2)
            tk = [r["llm_input_tokens"] for r in rows if r.get("llm_input_tokens") is not None]
            s["llm_input_tokens"] = sum(tk) if tk else None
            red = [r["reduction_pct"] for r in rows if r.get("reduction_pct") is not None]
            s["reduction_pct"] = round(sum(red) / len(red), 1) if red else None
            cons = [r["consistency"] for r in rows if "consistency" in r]
            s["consistency"] = min(cons) if cons else None
            out["summary"][ap] = s
    fast = [a for a in approaches if a in ("pattern", "semgrep", "trace")]
    for group, names in (("clean", clean if clean is not None else CLEAN), ("other", other if other is not None else OTHER)):
        for name in names:
            repo = os.path.join(bench, name)
            if not os.path.isdir(repo): continue
            row = {"loc": B.loc(repo)}
            for ap in fast:
                F, info, _ = run_approach(ap, repo, osv)
                if F is None: continue
                L = M.live(F); hi = sum(1 for t in L if t["severity"] in ("Critical", "High"))
                row[ap] = {"findings": len(L), "high_or_critical": hi, "per_kloc": round(len(L) / max(row["loc"], 1) * 1000, 2), **info}
            out[group][name] = row
            log(f"[{group}] {name}: " + ", ".join(f"{ap} {row[ap]['findings']} ({row[ap]['high_or_critical']} high+)" for ap in fast if ap in row))
    return out

def tok_repo(repo):
    n = 0
    for _, p in B.source_files(repo):
        with open(p, encoding="utf8", errors="replace") as f: n += tok(f.read())
    return n

def report(res):
    L = ["# TRACE evaluation (Objective 3)", "", f"Created {res['created']}. Benchmarks: {', '.join(res['gold']) or '-'}. OSV dependency lookup: {'on' if res['osv'] else 'off'}.", "",
         "## Overall (micro-averaged over the gold-labelled apps)", "",
         "| Approach | Findings | Precision | Recall | F1 | FDR | FPR (category) | LLM input tokens | Token reduction | Runtime (s) | Consistency |", "|---|---|---|---|---|---|---|---|---|---|---|"]
    for ap, s in res["summary"].items():
        L.append(f"| {ap} | {s['findings']} | {s['precision']} | {s['recall']} ({s['gold_found']}/{s['gold']}) | {s['f1']} | {s['fdr']} | {s['fpr']} | {s['llm_input_tokens'] if s['llm_input_tokens'] is not None else '-'} | "
                 f"{str(s['reduction_pct']) + '%' if s['reduction_pct'] is not None else '-'} | {s['seconds']} | {s['consistency'] if s['consistency'] is not None else '-'} |")
    if res.get("llm_errors"):
        L += ["", "**LLM calls that failed** (those rows contain the rule findings only):", ""] + [f"- {k}: {v}" for k, v in res["llm_errors"].items()]
    L += ["", "## Per app", ""]
    for name, row in res["gold"].items():
        L += [f"### {name} ({row['loc']} lines of code, ~{row['raw_tokens']} source tokens)", "", "| Approach | Findings | Precision | Recall | F1 | FPR | Missed gold items |", "|---|---|---|---|---|---|---|"]
        for ap in res["approaches"]:
            r = row.get(ap)
            if not r: continue
            if "skipped" in r: L.append(f"| {ap} | skipped ({r['skipped']}) | | | | | |"); continue
            L.append(f"| {ap} | {r['findings']} | {r['precision']} | {r['recall']} ({r['gold_found']}/{r['gold']}) | {r['f1']} | {r['fpr']} | {', '.join(r['missed']) or '-'} |")
        L.append("")
    for group, title in (("clean", "Apps not known to be vulnerable (every finding is a candidate false alarm)"), ("other", "Vulnerable apps without gold labels")):
        if not res[group]: continue
        aps = sorted({ap for row in res[group].values() for ap in row if ap != "loc"})
        L += [f"## {title}", "", "| App | LOC | " + " | ".join(f"{ap} findings (high+)" for ap in aps) + " |", "|---|---|" + "---|" * len(aps)]
        for name, row in res[group].items():
            L.append(f"| {name} | {row['loc']} | " + " | ".join(f"{row[ap]['findings']} ({row[ap]['high_or_critical']})" if ap in row else "-" for ap in aps) + " |")
        L.append("")
    L += ["## Definitions", "",
          "- **Precision** = findings matching at least one gold item / findings. Gold labels list documented vulnerabilities only, so unmatched findings are not necessarily wrong (precision is a lower bound).",
          "- **Recall** = gold items found / gold items. **F1** = harmonic mean. **FDR** = 1 - precision.",
          "- **FPR (category level)**: per app, 13 cells (6 STRIDE + 7 LINDDUN categories); a cell is positive if a gold item accepts that category. FPR = false-positive cells / negative cells.",
          "- **LLM input tokens**: what the approach sends to an LLM (TRACE: the compact architecture; raw-llm: the truncated source). Token reduction = 1 - compact / full source tokens (~4 chars per token).",
          "- **Consistency**: Jaccard similarity of findings between repeated runs (1.0 = identical).",
          "- Gold labels carry no severity, so severity agreement is not measured; severity counts are in latest.json.", ""]
    return "\n".join(L)

def main(argv=None):
    from ..config import load_env
    load_env()
    ap = argparse.ArgumentParser(prog="trace_tool.evaluation")
    ap.add_argument("--bench", default=os.path.join(os.path.dirname(os.path.dirname(HERE)), "trace_bench"))
    ap.add_argument("--llm-models", nargs="*", default=[], help="Ollama models for TRACE + LLM (e.g. qwen2.5-coder:7b trace-qwen)")
    ap.add_argument("--raw-llm", nargs="*", default=[], help="Ollama models for the plain-LLM-on-raw-code baseline")
    ap.add_argument("--no-pattern", action="store_true"); ap.add_argument("--no-osv", action="store_true")
    ap.add_argument("--repeat", type=int, default=2, help="runs per approach for the consistency metric (LLM approaches: 1 unless --repeat-llm)")
    ap.add_argument("--repeat-llm", action="store_true", help="also repeat LLM approaches (slow)")
    ap.add_argument("--no-extra", action="store_true", help="skip the clean / unlabelled app groups")
    ap.add_argument("--out", default=os.path.join(HERE, "results"))
    a = ap.parse_args(argv); warnings.simplefilter("ignore")
    osv = not a.no_osv and os.path.isfile(os.path.join(os.path.expanduser("~"), ".trace_tool", "osv.sqlite"))
    fast = ([] if a.no_pattern else ["pattern"]) + (["semgrep"] if B.semgrep_available() else []) + ["trace"]
    slow = [f"raw-llm:{m}" for m in a.raw_llm] + [f"trace+llm:{m}" for m in a.llm_models]
    bench = os.path.abspath(a.bench); log = lambda *x: print(*x, flush=True)
    res = evaluate(bench, fast, osv, a.repeat, [] if a.no_extra else None, [] if a.no_extra else None, log=log)
    if slow:
        os.environ.setdefault("TRACE_OLLAMA_KEEP_ALIVE", "0")   # unload after each call: never two 7B models in RAM at once
        for ap_ in slow:   # one model at a time over all repos
            r2 = evaluate(bench, [ap_], osv, a.repeat if a.repeat_llm else 1, [], [], log=log)
            for k in ("gold", "summary"):
                for name, v in r2[k].items(): res[k].setdefault(name, {}).update(v)
        res["approaches"] = fast + slow
    res["llm_errors"] = {f"{n}/{ap_}": r[ap_]["llm"]["error"] for n, r in res["gold"].items() for ap_ in res["approaches"]
                         if isinstance(r.get(ap_), dict) and (r[ap_].get("llm") or {}).get("error")}
    os.makedirs(a.out, exist_ok=True); stamp = time.strftime("%Y%m%d-%H%M%S"); md = report(res)
    for base in ("latest", f"eval_{stamp}"):
        with open(os.path.join(a.out, base + ".json"), "w", encoding="utf8") as f: json.dump(res, f, indent=1)
        with open(os.path.join(a.out, base + ".md"), "w", encoding="utf8") as f: f.write(md)
    print(md); print("results ->", os.path.join(a.out, "latest.md"))

if __name__ == "__main__": main()
