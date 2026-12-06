"""SARIF 2.1.0 export (GitHub code scanning, VS Code SARIF viewer, CI). Rejected findings are left out; every result
carries its STRIDE/LINDDUN category, severity, risk and validation status as properties."""

LEVEL = {"Critical": "error", "High": "error", "Medium": "warning", "Low": "note"}
SCORE = {"Critical": "9.5", "High": "7.5", "Medium": "5.0", "Low": "2.0"}   # GitHub's security-severity scale

def _locations(t):
    out = []
    for e in t["evidence"]:
        if e.get("kind") == "code" and e.get("file"):
            out.append({"physicalLocation": {"artifactLocation": {"uri": e["file"].replace("\\", "/"), "uriBaseId": "SRCROOT"},
                                             "region": {"startLine": max(1, int(e.get("line") or 1))}}})
        elif e.get("kind") == "pkg" and e.get("file"):
            out.append({"physicalLocation": {"artifactLocation": {"uri": e["file"].replace("\\", "/"), "uriBaseId": "SRCROOT"}}})
    return out[:10]

def to_sarif(A, findings, source=None):
    rules, results = {}, []
    for t in findings:
        if t.get("status") == "rejected": continue
        rid = t.get("rule") or "TRACE"
        if rid not in rules:
            rules[rid] = {"id": rid, "name": rid.replace("-", " "), "shortDescription": {"text": t["title"][:120]},
                          "fullDescription": {"text": t.get("rationale", "")[:500]}, "help": {"text": t.get("mitigation", "")[:500]},
                          "properties": {"tags": ["security", t["framework"], t["category"]] + ([t["owasp"]] if t.get("owasp") else []),
                                         "security-severity": SCORE[t["severity"]]}}
        msg = t["title"] + (f". {t['rationale']}" if t.get("rationale") else "")
        results.append({"ruleId": rid, "level": LEVEL[t["severity"]], "message": {"text": msg[:1000]}, "locations": _locations(t),
                        "properties": {"traceId": t["id"], "framework": t["framework"], "category": t["category"], "severity": t["severity"],
                                       "risk": t["risk"], "status": t.get("status"), "source": t.get("source"), "attackPath": t.get("attack_path", []),
                                       "mitigation": t.get("mitigation", "")}})
    run = {"tool": {"driver": {"name": "TRACE", "version": "1.0", "rules": list(rules.values())}},
           "originalUriBaseIds": {"SRCROOT": {"description": {"text": f"root of repository {A.get('repo', '')}"}}},
           "results": results}
    if source and source.get("url"):   # lets GitHub code scanning / viewers link results to the exact commit
        run["versionControlProvenance"] = [{"repositoryUri": source["url"], "revisionId": source.get("commit", ""), "branch": source.get("ref") or "",
                                            "mappedTo": {"uriBaseId": "SRCROOT"}}]
    return {"$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0", "runs": [run]}
