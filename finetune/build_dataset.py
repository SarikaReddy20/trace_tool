"""
Builds the fine-tuning dataset (chat JSONL) from synthetic apps and real repositories.

    python -m trace_tool.finetune.build_dataset --bench ../trace_bench --synth 700

Each example = [system: llm.SYSTEM, user: llm.user_prompt(compact, findings), assistant: JSON answer].
The answer holds `notes` for the top rule findings and `additional_threats` from the teacher (teacher.py),
plus (augmentation, train only) a few rule findings hidden from the prompt that the model must recover.

Split is by source repository so nothing leaks between sets:
  test  = NodeGoat, dvna, Vulnerable-Flask-App (full repos, hand-written gold labels in evaluation/gold/) + synthetic seeds % 10 == 0
  val   = vuln-nodejs-app, microblog (+ file-subset variants) + synthetic seeds % 10 == 1
  train = every other real repo (+ variants) + remaining synthetic seeds
"""
import argparse, collections, json, os, random, re, shutil, tempfile, warnings
from ..extractor import extract, EXT, SKIP_DIRS
from ..graph import build_arch, compact, arch_ids
from ..threats import run_rules, STRIDE, LINDDUN
from ..llm import SYSTEM, user_prompt
from .teacher import label, notes, strip_private
from .synth import generate

HERE = os.path.dirname(os.path.abspath(__file__))
TEST_REPOS = ["NodeGoat", "dvna", "Vulnerable-Flask-App"]
VAL_REPOS = ["vuln-nodejs-app", "microblog"]

def analyze(path, osv):
    ex = extract(path); pk = None
    if osv:
        from ..osv import lookup
        pk = lookup(ex.pkgs)
    A = build_arch(ex, pk); return A, run_rules(A), compact(A)

def as_proposal(t, ids):
    """A rule finding re-expressed as an additional_threats item (used when it is hidden from the prompt)."""
    ev = [e["id"] for e in t["evidence"] if e["id"] in ids]
    aff = [i for i in t["affected"] if i in ids]; path = [i for i in t["attack_path"] if i in ids] or aff
    if not (ev and aff and path): return None
    return {"title": re.sub(r" \(\d+ locations\)$", "", t["title"]), "framework": t["framework"], "category": t["category"],
            "severity": "High" if t["severity"] == "Critical" else t["severity"], "affected": aff[:6], "attack_path": path, "evidence": ev[:4],
            "rationale": t["rationale"], "mitigation": t["mitigation"], "_pattern": "hidden:" + t["rule"]}

def check(answer, ctext):
    ids = arch_ids(ctext)
    for c in answer["additional_threats"]:
        if not (c["framework"] in ("STRIDE", "LINDDUN") and c["category"] in (STRIDE if c["framework"] == "STRIDE" else LINDDUN)): raise ValueError(f"bad category in label: {c}")
        if c["severity"] not in ("High", "Medium", "Low"): raise ValueError(f"bad severity in label: {c}")
        for k in ("affected", "attack_path", "evidence"):
            if not (c[k] and all(i in ids for i in c[k])): raise ValueError(f"label cites unknown ids in {k}: {c[k]}")

def make_example(A, F, ctext, rng, hide=0):
    F = [dict(t) for t in F]; hidden = []
    if hide:
        ids = arch_ids(ctext)
        cand = [t for t in F if t["rule"].startswith(("SIG-", "ARC-")) and as_proposal(t, ids)]
        for t in rng.sample(cand, min(hide, len(cand))): hidden.append(as_proposal(t, ids)); F.remove(t)
        for i, t in enumerate(F): t["id"] = f"T{i+1}"
    extra = (hidden + label(A, F))[:5]
    answer = {"notes": notes(A, F), "additional_threats": strip_private(extra)}
    check(answer, ctext)
    return {"messages": [{"role": "system", "content": SYSTEM}, {"role": "user", "content": user_prompt(ctext, F)},
                         {"role": "assistant", "content": json.dumps(answer, ensure_ascii=False)}],
            "labels": [t["_pattern"] for t in extra]}

def source_files(repo):
    out = []
    for root, dirs, files in os.walk(repo):
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS and not d.startswith(".")]
        out += [os.path.join(root, f) for f in files if os.path.splitext(f)[1].lower() in EXT]
    return out

def variant(repo, dst, rng):
    """Copy of `repo` with a random subset of its source files (plus manifests), giving a different architecture."""
    keep = [f for f in source_files(repo) if rng.random() < rng.uniform(0.45, 0.85)]
    for f in keep + [os.path.join(repo, m) for m in ("package.json", "requirements.txt") if os.path.isfile(os.path.join(repo, m))]:
        t = os.path.join(dst, os.path.relpath(f, repo)); os.makedirs(os.path.dirname(t), exist_ok=True); shutil.copy2(f, t)

def main(argv=None):
    ap = argparse.ArgumentParser(prog="trace_tool.finetune.build_dataset")
    ap.add_argument("--bench", default=os.path.join(os.path.dirname(os.path.dirname(HERE)), "trace_bench"), help="folder with cloned real repos")
    ap.add_argument("--out", default=os.path.join(HERE, "data"))
    ap.add_argument("--synth", type=int, default=700, help="number of synthetic apps")
    ap.add_argument("--variants", type=int, default=10, help="file-subset variants per real train repo (val gets a third)")
    ap.add_argument("--hide-rate", type=float, default=0.25, help="share of train examples that hide 1-2 rule findings")
    ap.add_argument("--max-tokens", type=int, default=4000, help="drop examples longer than this (estimated at 3.5 chars/token)")
    ap.add_argument("--no-osv", action="store_true"); ap.add_argument("--seed", type=int, default=7)
    a = ap.parse_args(argv); warnings.simplefilter("ignore")
    rng = random.Random(a.seed)  # data sampling, not security  # nosec B311
    osv = not a.no_osv; os.makedirs(a.out, exist_ok=True)
    rows = {"train": [], "val": [], "test": []}; skipped = collections.Counter(); tmp = tempfile.mkdtemp(prefix="trace_ft_")
    def add(split, ex, meta):
        n = sum(len(m["content"]) for m in ex["messages"]) / 3.5
        if n > a.max_tokens: skipped["too_long"] += 1; return
        ex["meta"] = {**meta, "split": split, "labels": ex.pop("labels"), "tokens_est": int(n)}; rows[split].append(ex)
    try:
        # ---- synthetic apps
        for seed in range(a.synth):
            split = "test" if seed % 10 == 0 else "val" if seed % 10 == 1 else "train"
            p = os.path.join(tmp, f"synth_{seed}"); s = generate(p, 1000 + seed)
            A, F, ct = analyze(p, osv)
            if not A["entrypoints"]: skipped["no_routes"] += 1; continue
            hide = rng.choice([1, 2]) if split == "train" and rng.random() < a.hide_rate else 0
            add(split, make_example(A, F, ct, rng, hide), {"source": f"synth_{seed}", "kind": "synthetic", "lang": s["lang"], "hidden": hide})
            shutil.rmtree(p)
        # ---- real repos
        bench = os.path.abspath(a.bench)
        for name in sorted(os.listdir(bench)):
            repo = os.path.join(bench, name)
            if not os.path.isdir(repo): continue
            split = "test" if name in TEST_REPOS else "val" if name in VAL_REPOS else "train"
            A, F, ct = analyze(repo, osv)
            if not A["entrypoints"]: skipped["no_routes"] += 1; continue
            add(split, make_example(A, F, ct, rng), {"source": name, "kind": "real", "variant": 0, "hidden": 0,
                                                     "gold": f"evaluation/gold/{name}.json" if name in TEST_REPOS else None})
            if split == "test": continue
            for v in range(1, (a.variants if split == "train" else max(1, a.variants // 3)) + 1):
                d = os.path.join(tmp, f"{name}_v{v}"); variant(repo, d, rng)
                A, F, ct = analyze(d, osv)
                if not A["entrypoints"]: skipped["variant_no_routes"] += 1; shutil.rmtree(d); continue
                A["repo"] = name
                hide = rng.choice([1, 2]) if split == "train" and rng.random() < a.hide_rate else 0
                add(split, make_example(A, F, compact(A), rng, hide), {"source": name, "kind": "real", "variant": v, "hidden": hide})
                shutil.rmtree(d)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    stats = {"skipped": dict(skipped)}
    for split, xs in rows.items():
        rng.shuffle(xs) if split == "train" else None
        with open(os.path.join(a.out, f"{split}.jsonl"), "w", encoding="utf8") as fh:
            for x in xs: fh.write(json.dumps(x, ensure_ascii=False) + "\n")
        lab = collections.Counter(l.split(":")[0] if l.startswith("hidden") else l for x in xs for l in x["meta"]["labels"])
        toks = sorted(x["meta"]["tokens_est"] for x in xs)
        stats[split] = {"examples": len(xs), "synthetic": sum(x["meta"]["kind"] == "synthetic" for x in xs), "real": sum(x["meta"]["kind"] == "real" for x in xs),
                        "sources": sorted({x["meta"]["source"] for x in xs if x["meta"]["kind"] == "real"}),
                        "empty_additional": sum(not x["meta"]["labels"] for x in xs), "label_counts": dict(lab),
                        "tokens_est": {"median": toks[len(toks) // 2] if toks else 0, "max": toks[-1] if toks else 0, "total": sum(toks)}}
    with open(os.path.join(a.out, "stats.json"), "w", encoding="utf8") as f: json.dump(stats, f, indent=1)
    print(json.dumps(stats, indent=1))

if __name__ == "__main__": main()
