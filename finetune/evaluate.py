"""
Evaluates rules-only vs rules+LLM for one or more Ollama models (e.g. the base model and the fine-tuned one).

    python -m trace_tool.finetune.evaluate --models qwen2.5-coder:7b trace-qwen --bench ../trace_bench --synth-limit 20

1. Benchmark repos with hand-written gold labels (evaluation/gold/*.json): runs the real pipeline (rules, then llm.enrich) and reports
   gold recall for rules only and rules+LLM, which gold items the LLM added, and the precision of accepted LLM proposals.
2. Synthetic test split (data/test.jsonl): sends the exact training-format prompt and scores additional_threats against the
   teacher labels (framework + category + overlapping affected ids): precision / recall / F1, JSON validity, invalid-id rate.
"""
import argparse, json, os, time, warnings
from ..graph import arch_ids
from ..threats import STRIDE, LINDDUN
from ..llm import LLM, enrich, _parse, SYSTEM, id_list
from .build_dataset import TEST_REPOS, analyze
from ..evaluation.metrics import gold_match, coverage, load_gold

HERE = os.path.dirname(os.path.abspath(__file__))
def valid(c, ids):
    try:
        fw, cat = c["framework"], c["category"]
        for k in ("affected", "attack_path", "evidence"): c[k] = id_list(c.get(k))   # same normalisation as llm.enrich
        ok = fw in ("STRIDE", "LINDDUN") and cat in (STRIDE if fw == "STRIDE" else LINDDUN) and c["severity"] in ("High", "Medium", "Low")
        return ok and all(isinstance(c.get(k), list) and c[k] and all(i in ids for i in c[k]) for k in ("affected", "attack_path", "evidence"))
    except Exception: return False

def same(p, t): return p["framework"] == t["framework"] and p["category"] == t["category"] and bool(set(p["affected"]) & set(t["affected"]))

def eval_repos(models, bench, repos=None):
    out = {}
    for name in repos or TEST_REPOS:
        gold = load_gold(name); repo = os.path.join(bench, name)
        if not os.path.isdir(repo): raise SystemExit(f"benchmark repo not found: {repo} (pass --bench)")
        A, F, ct = analyze(repo, osv=True)
        base = coverage(F, gold, A); r = {"gold_items": len(gold["threats"]), "rules": {"found": sum(bool(v) for v in base.values()), "findings": len(F), "missed": [g for g, v in base.items() if not v]}}
        for m in models:
            F2 = [dict(t) for t in F]; t0 = time.time(); st = enrich(A, ct, F2, LLM("ollama", m, timeout=1800))
            cov = coverage(F2, gold, A); llm = [t for t in F2 if t.get("source") == "llm"]
            hits = [t for t in llm if any(gold_match(t, g, A) for g in gold["threats"])]
            r[m] = {"found": sum(bool(v) for v in cov.values()), "added_gold": [g for g in cov if cov[g] and not base[g]],
                    "llm_proposed": st["proposed"], "llm_accepted": st["accepted"], "llm_invalid": st["rejected_invalid"], "llm_gold_hits": len(hits),
                    "llm_precision_vs_gold": round(len(hits) / len(llm), 3) if llm else None, "notes": st["notes_applied"], "error": st["error"],
                    "seconds": round(time.time() - t0, 1), "accepted_titles": [t["title"] for t in llm]}
            print(f"[{name}] {m}: gold {r[m]['found']}/{len(gold['threats'])} (rules {r['rules']['found']}), accepted {st['accepted']}/{st['proposed']}, gold hits {len(hits)}", flush=True)
        out[name] = r
    return out

def eval_synth(models, data, limit):
    with open(os.path.join(data, "test.jsonl"), encoding="utf8") as f: rows = [json.loads(l) for l in f]
    rows = [r for r in rows if r["meta"]["kind"] == "synthetic"][:limit]; out = {}
    for m in models:
        llm = LLM("ollama", m, timeout=1800); agg = {"examples": 0, "json_valid": 0, "proposed": 0, "valid": 0, "tp": 0, "gold": 0, "seconds": 0.0}
        for r in rows:
            user = r["messages"][1]["content"]; ids = arch_ids(user.split("\n\nFINDINGS\n")[0]); target = json.loads(r["messages"][2]["content"])["additional_threats"]
            t0 = time.time()
            try: data_ = _parse(llm.chat(SYSTEM, user))
            except Exception as e: data_ = None; print(f"  {m}: {type(e).__name__}: {e}")
            agg["seconds"] += time.time() - t0; agg["examples"] += 1; agg["gold"] += len(target)
            if not isinstance(data_, dict): continue
            agg["json_valid"] += 1
            props = [c for c in (data_.get("additional_threats") or [])[:5] if isinstance(c, dict)]; ok = [c for c in props if valid(c, ids)]
            agg["proposed"] += len(props); agg["valid"] += len(ok)
            used = set()
            for p in ok:
                j = next((j for j, t in enumerate(target) if j not in used and same(p, t)), None)
                if j is not None: used.add(j); agg["tp"] += 1
        P = agg["tp"] / agg["valid"] if agg["valid"] else 0.0; R = agg["tp"] / agg["gold"] if agg["gold"] else 0.0
        out[m] = {**agg, "seconds": round(agg["seconds"], 1), "precision": round(P, 3), "recall": round(R, 3), "f1": round(2 * P * R / (P + R), 3) if P + R else 0.0,
                  "invalid_rate": round(1 - agg["valid"] / agg["proposed"], 3) if agg["proposed"] else None}
        print(f"[synthetic x{agg['examples']}] {m}: P {out[m]['precision']} R {out[m]['recall']} F1 {out[m]['f1']} invalid {out[m]['invalid_rate']}", flush=True)
    return out

def report(res):
    L = ["# TRACE fine-tuning evaluation", "", "## Benchmarks (hand-written gold labels)", ""]
    models = [k for k in next(iter(res["repos"].values()), {}) if k not in ("gold_items", "rules")] if res.get("repos") else []
    if res.get("repos"):
        L += ["| Repo | Gold | Rules only |" + "".join(f" Rules + {m} |" for m in models), "|---|---|---|" + "---|" * len(models)]
        for n, r in res["repos"].items():
            L.append(f"| {n} | {r['gold_items']} | {r['rules']['found']} |" + "".join(f" {x} |" for x in (f"{r[m]['found']} (+{len(r[m]['added_gold'])}; accepted {r[m]['llm_accepted']}/{r[m]['llm_proposed']}, gold-precision {r[m]['llm_precision_vs_gold']})" for m in models)))
        L += ["", "Missed by rules: " + "; ".join(f"{n}: {', '.join(r['rules']['missed']) or '-'}" for n, r in res["repos"].items()), ""]
    if res.get("synthetic"):
        L += ["## Synthetic test split (teacher labels)", "", "| Model | Examples | JSON valid | Proposed | Valid ids | Precision | Recall | F1 | Avg s/example |", "|---|---|---|---|---|---|---|---|---|"]
        for m, s in res["synthetic"].items():
            L.append(f"| {m} | {s['examples']} | {s['json_valid']} | {s['proposed']} | {s['valid']} | {s['precision']} | {s['recall']} | {s['f1']} | {round(s['seconds'] / max(s['examples'], 1), 1)} |")
    return "\n".join(L) + "\n"

def main(argv=None):
    from ..config import load_env
    load_env()
    ap = argparse.ArgumentParser(prog="trace_tool.finetune.evaluate")
    ap.add_argument("--models", nargs="*", default=[], help="Ollama model names; none = rules-only gold coverage")
    ap.add_argument("--bench", default=os.path.join(os.path.dirname(os.path.dirname(HERE)), "trace_bench"))
    ap.add_argument("--data", default=os.path.join(HERE, "data")); ap.add_argument("--synth-limit", type=int, default=20)
    ap.add_argument("--repos", nargs="*", help="subset of the test repos"); ap.add_argument("--skip-repos", action="store_true"); ap.add_argument("--skip-synth", action="store_true")
    ap.add_argument("--out", default=os.path.join(HERE, "results"))
    a = ap.parse_args(argv); warnings.simplefilter("ignore"); os.makedirs(a.out, exist_ok=True)
    res = {"models": a.models}
    if not a.skip_repos: res["repos"] = eval_repos(a.models, os.path.abspath(a.bench), a.repos)
    if a.models and not a.skip_synth and a.synth_limit: res["synthetic"] = eval_synth(a.models, a.data, a.synth_limit)
    tag = ("_".join(m.replace(":", "-").replace("/", "-") for m in a.models) or "rules") + ("_" + "-".join(a.repos) if a.repos else "")
    with open(os.path.join(a.out, f"eval_{tag}.json"), "w", encoding="utf8") as f: json.dump(res, f, indent=1)
    with open(os.path.join(a.out, f"eval_{tag}.md"), "w", encoding="utf8") as f: f.write(report(res))
    print(report(res))

if __name__ == "__main__": main()
