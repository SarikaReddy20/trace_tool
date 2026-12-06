"""Markdown report + Mermaid architecture diagram."""
import collections

ORDER = ["Critical", "High", "Medium", "Low"]
# characters that could close a Mermaid label or inject markup/directives (quote, apostrophe, backtick, brackets, newline, backslash)
_BAD = set('"' "'" "`<>{}[]()|;") | {chr(10), chr(13), chr(92)}

def lbl(s):
    """Repo-derived text inside a Mermaid label."""
    return "".join(ch for ch in str(s) if ch not in _BAD)[:60]

def md(s):
    """Repo-derived text inside a Markdown table cell or inline code span."""
    return " ".join(str(s).replace("|", "/").replace("`", "'").split())

def mermaid(A, max_edges=45):
    L = ["flowchart LR", '  NET(("Internet"))']
    for c in A["components"]: L.append(f'  {c["id"]}["{c["id"]} {lbl(c["name"].split("/")[-1])}<br/>{lbl(c["kind"])}"]')
    for d in A["datastores"]: L.append(f'  {d["id"]}[("{d["id"]} {lbl(d["type"])}")]')
    for x in A["externals"]: L.append(f'  {x["id"]}{{{{"{x["id"]} ext {lbl(x["host"])}"}}}}')
    n = 0; seen = set()
    for e in A["entrypoints"]:
        if e["comp"] and e["public"] and (e["comp"]) not in seen and n < max_edges: seen.add(e["comp"]); L.append(f'  NET -->|public| {e["comp"]}'); n += 1
    for e in A["entrypoints"]:
        if e["comp"] and not e["public"] and ("a", e["comp"]) not in seen and n < max_edges: seen.add(("a", e["comp"])); L.append(f'  NET -.->|login| {e["comp"]}'); n += 1
    for f in A["flows"]:
        if f["kind"] != "entry" and n < max_edges: L.append(f'  {f["from"]} --> {f["to"]}'); n += 1
    return "\n".join(L)

def write_report(path, A, findings, paths, metrics, vstats, llm_stats, source=None):
    L = [f"# TRACE threat assessment: {md(A['repo'])}", ""]
    if source and source.get("url"): L += [f"Source: {md(source['url'])} (branch {md(source.get('ref') or '-')}, commit `{md(source.get('commit', '')[:12])}`)", ""]
    L += ["## Summary", "", f"- Languages: {', '.join(A['languages'])} | files {A['stats']['files']} | functions {A['stats']['functions']} | API entrypoints {A['stats']['entrypoints']} | security signals {A['stats']['signals']}",
          f"- LLM context: ~{metrics['raw_tokens']:,} tokens of source reduced to ~{metrics['compact_tokens']:,} ({metrics['reduction_pct']}% reduction)",
          f"- Timing: extraction {metrics['extract_s']}s, threat analysis + validation {metrics['analyze_s']}s",
          f"- Evidence validation: {vstats['validated']} validated, {vstats['unverified']} unverified, {vstats['rejected']} rejected", ""]
    tbl = collections.Counter((t["severity"], t["framework"]) for t in findings)
    L += ["| Severity | STRIDE | LINDDUN |", "|---|---|---|"] + [f"| {s} | {tbl[(s,'STRIDE')]} | {tbl[(s,'LINDDUN')]} |" for s in ORDER] + [""]
    if llm_stats and llm_stats["provider"] != "none":
        L += [f"- LLM ({llm_stats['provider']}/{llm_stats['model']}): notes on {llm_stats['notes_applied']} findings; proposed {llm_stats['proposed']}, accepted {llm_stats['accepted']}, rejected as invalid {llm_stats['rejected_invalid']}" + (f"; error: {md(llm_stats['error'])}" if llm_stats["error"] else ""), ""]
    L += ["## Architecture", "", "```mermaid", mermaid(A), "```", ""]
    L += ["## Attack paths", "", "| Path | Severity | Requires | Goal | Findings |", "|---|---|---|---|---|"]
    for a in paths[:12]: L.append(f"| {a['id']}: {' → '.join(a['path'])} | {a['severity']} | {a['requires']} | {md(a['goal'])} | {', '.join(a['findings'])} |")
    L += ["", "## Findings", ""]
    for t in findings:
        L += [f"### {t['id']} [{t['severity']}] {md(t['title'])}", "",
              f"{t['framework']} / {t['category']}" + (f" | OWASP {t['owasp']}" if t.get("owasp") else "") + f" | risk {t['risk']} (impact {t['factors'].get('impact','?')} x likelihood {t['factors'].get('likelihood','?')}) | status **{t['status']}** | source {t['source']}", ""]
        if t["attack_path"]: L.append(f"- Attack path: {' → '.join(t['attack_path'])}" + (f" ({md(t['goal'])})" if t["goal"] else ""))
        L.append(f"- Why: {md(t['rationale'])}")
        if t.get("llm_why"): L.append(f"- LLM view: {md(t['llm_why'])}")
        L.append(f"- Fix: {md(t['mitigation'])}")
        if t.get("llm_fix"): L.append(f"- LLM fix: {md(t['llm_fix'])}")
        if t["factors"].get("notes"): L.append(f"- Note: {t['factors']['notes']}")
        L.append("- Evidence:")
        for e in t["evidence"]:
            L.append(f"  - `{md(e['file'])}:{e['line']}` {e['id']}: `{md(e['snippet'])}`" if e["kind"] == "code" else f"  - {md(e.get('desc') or e.get('name') or e['id'])} ({e['kind']})")
        for n in t.get("validation_notes", []): L.append(f"- Validation: {md(n)}")
        if t.get("reviewer"): L.append(f"- Reviewer: **{t['reviewer']['verdict']}** {md(t['reviewer']['comment'])}")
        L.append("")
    L += ["## Limitations", "", "- Static, heuristic analysis of JavaScript/Node and Python (Flask/FastAPI-style) code; route prefixes added via `app.use('/x', router)` are not composed.",
          "- Templates (XSS in views), business-logic flaws and runtime configuration are not analysed. 'Absence' findings (no CSRF/TLS/rate limit) only consider code in this repo; infrastructure (reverse proxy, WAF) may provide the control.",
          "- Taint tracking is intra-/inter-procedural by name resolution, not full data-flow analysis; 'unverified' and 'candidate' findings need human review.", ""]
    with open(path, "w", encoding="utf8") as f: f.write("\n".join(L))
