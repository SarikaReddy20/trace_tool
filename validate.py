"""
Objective 2 (part 2): evidence validation. Every finding is re-checked against the codebase *as it is on disk now*.
  validated  - every cited file:line still contains the cited code; every 'absence' claim still holds
  unverified - a citation does not match (stale analysis, moved code, or an unsupported LLM claim)
  rejected   - an absence claim is contradicted (the control actually exists) -> treated as false positive
Reviewer feedback (--feedback file) can additionally mark findings confirmed / false_positive with a comment.
"""
import re, json
from .extractor import Extraction, load_files
from .graph import arch_ids, compact, arch_all_ids

def read_lower(p):
    with open(p, encoding="utf8", errors="ignore") as f: return f.read().lower()

def norm(s): return " ".join(s.split())

def validate(findings, A, repo, compact_text=None):
    ex = Extraction(repo); load_files(ex)
    full = arch_all_ids(A); llm_ids = arch_ids(compact_text or compact(A)) | {"APP"}; stats = {"validated": 0, "unverified": 0, "rejected": 0}
    for t in findings:
        notes, status = [], "validated"
        ids = llm_ids if t.get("source") == "llm" else full
        bad_ids = [i for i in t["affected"] + t["attack_path"] + [e["id"] for e in t["evidence"]] if i not in ids and i != "APP"]
        if bad_ids: status = "unverified"; notes.append(f"unknown ids: {sorted(set(bad_ids))}")
        if not t["evidence"]: status = "unverified"; notes.append("no evidence cited")
        for e in t["evidence"]:
            if e["kind"] == "code":
                sf = ex.fileset.get(e["file"])
                if sf is None or not (1 <= e["line"] <= len(sf.lines)): status = "unverified"; notes.append(f"{e['file']}:{e['line']} not found"); continue
                if norm(e["check"]) not in norm(sf.lines[e["line"] - 1]): status = "unverified"; notes.append(f"{e['file']}:{e['line']} no longer matches '{e['check'][:25]}'")
            elif e["kind"] == "absence":
                text = ex.repo_text if e["scope"] == "repo" else ex.code_text
                m = re.search(e["pattern"], text, re.I)
                if m: status = "rejected"; notes.append(f"control exists: '{m.group(0)}' found - absence claim contradicted")
            elif e["kind"] == "pkg":
                import os
                p = os.path.join(repo, e["file"]) if e.get("file") else ""
                txt_ = read_lower(p) if p and os.path.isfile(p) else ex.code_text.lower()
                if e["name"].lower() not in txt_: status = "unverified"; notes.append(f"package '{e['name']}' not found in {e.get('file') or 'code'}")
        if t.get("source") == "llm" and status == "validated": status = "unverified"; notes.append("LLM-proposed: ids exist but needs human review")
        t["status"] = status; t["validation_notes"] = notes; stats[status] += 1
    return stats

VERDICTS = ("confirmed", "false_positive")

def apply_feedback(findings, fb):
    """fb: path to {"T3": {"verdict": "confirmed|false_positive", "comment": "..."}} or that dict. Unknown verdicts are ignored."""
    if isinstance(fb, str):
        with open(fb, encoding="utf-8-sig") as f: fb = json.load(f)
    if not isinstance(fb, dict): raise ValueError("feedback must be a JSON object keyed by finding id")
    seen = dict.fromkeys(VERDICTS, 0)
    for t in findings:
        r = fb.get(t["id"])
        if isinstance(r, dict) and r.get("verdict") in VERDICTS:
            t["reviewer"] = {"verdict": r["verdict"], "comment": str(r.get("comment", ""))[:1000]}
            seen[r["verdict"]] += 1
    n = sum(seen.values())
    return {**seen, "reviewed": n, "reviewer_precision": round(seen["confirmed"] / n, 3) if n else None}
