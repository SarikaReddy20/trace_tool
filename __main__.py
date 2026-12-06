import argparse, sys
from .pipeline import run_source, write_outputs, summary_line
from .gitsrc import GitError
from .config import load_env

def main(argv=None):
    load_env()
    ap = argparse.ArgumentParser(prog="trace_tool", description="Architecture-aware threat assessment (STRIDE + LINDDUN) for a code repository")
    ap.add_argument("repo", help="local folder or https Git URL (e.g. https://github.com/OWASP/NodeGoat or .../tree/<branch>)")
    ap.add_argument("--ref", help="branch or tag to analyse (Git URLs only; default: the remote's default branch)")
    ap.add_argument("--out", default="trace_out")
    ap.add_argument("--llm", choices=["none", "ollama", "claude"], default="none")
    ap.add_argument("--model"); ap.add_argument("--host", help="Ollama host (default http://localhost:11434)")
    ap.add_argument("--osv", action="store_true", help="look up dependency CVEs in the local OSV database (build once: python -m trace_tool.osv --update)")
    ap.add_argument("--osv-db", help="path to the local OSV database (default ~/.trace_tool/osv.sqlite)")
    ap.add_argument("--feedback", help="JSON file {\"T3\": {\"verdict\": \"false_positive|confirmed\", \"comment\": \"...\"}}")
    ap.add_argument("--fail-on", choices=["Critical", "High", "Medium", "Low"], help="exit with code 1 if a non-rejected finding is at least this severe (for CI)")
    a = ap.parse_args(argv)
    try: res = run_source(a.repo, a.ref, llm=a.llm, model=a.model, host=a.host, osv=a.osv, osv_db=a.osv_db, feedback=a.feedback)
    except GitError as e: print(f"error: {e}", file=sys.stderr); return 2
    write_outputs(res, a.out)
    print(summary_line(res))
    if res["llm"]["provider"] != "none": print("llm:", res["llm"])
    print("outputs ->", a.out)
    if a.fail_on:
        rank = ["Critical", "High", "Medium", "Low"]
        bad = [t for t in res["findings"] if t["status"] != "rejected" and rank.index(t["severity"]) <= rank.index(a.fail_on)]
        if bad: print(f"fail-on {a.fail_on}: {len(bad)} finding(s)"); return 1
    return 0

if __name__ == "__main__": sys.exit(main())
