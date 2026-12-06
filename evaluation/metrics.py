"""Objective 3 metrics. Findings (from TRACE or a baseline) are matched to hand-written gold labels (gold/<repo>.json,
written from each app's documentation, not from tool output).

Matching rule (gold_match): same framework + an accepted category (or an alt_frameworks category), the finding cites one
of the gold item's routes or files (config-level items: an absence/package record), and its title/rationale matches the
item's keyword regex.

Metrics per repo (and micro-averaged over repos):
- precision  = findings that match >= 1 gold item / findings          (finding level; gold may be incomplete, so this is a lower bound)
- recall     = gold items matched by >= 1 finding / gold items
- F1, false-discovery rate = 1 - precision
- false-positive rate (category level): each repo has 13 cells (6 STRIDE + 7 LINDDUN categories). A cell is positive when a gold
  item accepts that category; the tool predicts a cell when it reports a finding in it. FPR = FP cells / (FP + TN cells).
"""
import json, os, re
from ..threats import STRIDE, LINDDUN

HERE = os.path.dirname(os.path.abspath(__file__))
GOLD_DIR = os.path.join(HERE, "gold")
CELLS = [("STRIDE", c) for c in STRIDE] + [("LINDDUN", c) for c in LINDDUN]
nf = lambda p: re.sub(r"^(\./)+", "", (p or "").replace("\\", "/").lower())

def gold_repos():
    return sorted(f[:-5] for f in os.listdir(GOLD_DIR) if f.endswith(".json"))

def load_gold(name):
    p = os.path.join(GOLD_DIR, f"{name}.json")
    if not os.path.isfile(p): return None
    with open(p, encoding="utf8") as f: return json.load(f)

def gold_match(t, g, A=None):
    fw_ok = (t["framework"] == g["framework"] and t["category"] in g["categories"]) or t["category"] in g.get("alt_frameworks", {}).get(t["framework"], [])
    if not fw_ok: return False
    if g.get("keywords") and not re.search(g["keywords"], f"{t['title']} {t.get('rationale', '')} {t.get('goal', '')}", re.I): return False
    E = {e["id"]: e for e in A["entrypoints"]} if A else {}; C = {c["id"]: c for c in A["components"]} if A else {}
    ids = list(t.get("affected", [])) + list(t.get("attack_path", [])) + [e.get("id") for e in t["evidence"]]
    routes = {f"{E[i]['method']} {E[i]['path']}" for i in ids if i in E}
    files = {nf(e.get("file")) for e in t["evidence"] if e.get("file")} | {nf(C[i]["file"]) for i in ids if i in C} | {nf(E[i]["file"]) for i in ids if i in E}
    if g["routes"] and routes & set(g["routes"]): return True
    if g["files"] and files & {nf(f) for f in g["files"]}: return True
    if not g["routes"] and any(e.get("kind") in ("absence", "pkg") for e in t["evidence"]): return True
    return False

def live(findings): return [t for t in findings if t.get("status") != "rejected"]

def coverage(findings, gold, A=None):
    """{gold id: [ids of findings that match it]}"""
    L = live(findings)
    return {g["gid"]: [t["id"] for t in L if gold_match(t, g, A)] for g in gold["threats"]}

def positive_cells(gold):
    pos = set()
    for g in gold["threats"]:
        pos |= {(g["framework"], c) for c in g["categories"]}
        for fw, cats in g.get("alt_frameworks", {}).items(): pos |= {(fw, c) for c in cats}
    return pos

def score(findings, gold, A=None):
    L = live(findings); cov = coverage(findings, gold, A)
    matched = {i for ids in cov.values() for i in ids}
    n, tp_f, covered, G = len(L), len(matched), sum(bool(v) for v in cov.values()), len(gold["threats"])
    P = tp_f / n if n else None; R = covered / G if G else None
    pos, pred = positive_cells(gold), {(t["framework"], t["category"]) for t in L}
    tp, fp = len(pred & pos), len(pred - pos); fn = len(pos - pred); tn = len(CELLS) - tp - fp - fn
    return {"findings": n, "matched_findings": tp_f, "gold": G, "gold_found": covered,
            "precision": _r(P), "recall": _r(R), "f1": _r(2 * P * R / (P + R)) if P and R else 0.0, "fdr": _r(1 - P) if P is not None else None,
            "cells": {"tp": tp, "fp": fp, "fn": fn, "tn": tn}, "fpr": _r(fp / (fp + tn)) if fp + tn else None,
            "missed": [g for g, v in cov.items() if not v],
            "unmatched": [t["title"] for t in L if t["id"] not in matched],
            "by_severity": {s: sum(1 for t in L if t["severity"] == s) for s in ("Critical", "High", "Medium", "Low")}}

def micro(rows):
    """Micro-average over repos: sums the counts, then computes the ratios."""
    s = lambda k: sum(r[k] for r in rows)
    n, m, g, gf = s("findings"), s("matched_findings"), s("gold"), s("gold_found")
    fp, tn = sum(r["cells"]["fp"] for r in rows), sum(r["cells"]["tn"] for r in rows)
    P = m / n if n else None; R = gf / g if g else None
    return {"findings": n, "matched_findings": m, "gold": g, "gold_found": gf, "precision": _r(P), "recall": _r(R),
            "f1": _r(2 * P * R / (P + R)) if P and R else 0.0, "fdr": _r(1 - P) if P is not None else None, "fpr": _r(fp / (fp + tn)) if fp + tn else None}

def signature(t):
    """Run-independent identity of a finding (ids like T3 are renumbered between runs)."""
    ev = sorted(f"{nf(e.get('file'))}:{e.get('line')}" for e in t["evidence"] if e.get("file"))
    return (t["framework"], t["category"], (t.get("rule") or "") if t.get("source") == "rule" else t["title"].lower(), tuple(ev))

def jaccard(a, b):
    A, B = {signature(t) for t in live(a)}, {signature(t) for t in live(b)}
    return _r(len(A & B) / len(A | B)) if A | B else 1.0

def _r(x): return round(x, 3) if x is not None else None
