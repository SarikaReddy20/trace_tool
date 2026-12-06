"""Optional settings from a `.env` file (standard library only; see .env.example for the variables).

Looked up in the trace_tool folder, then in the current working directory. Real environment variables always win over
the file, lines are KEY=VALUE (optional quotes, # comments), and only UPPER_CASE keys are read. `.env` is git-ignored:
keep secrets such as ANTHROPIC_API_KEY there, never in code.
"""
import os, re

HERE = os.path.dirname(os.path.abspath(__file__))
LINE = re.compile(r"^\s*(?:export\s+)?([A-Z_][A-Z0-9_]*)\s*=\s*(.*?)\s*$")

def parse(text):
    out = {}
    for raw in text.splitlines():
        if not raw.strip() or raw.lstrip().startswith("#"): continue
        m = LINE.match(raw)
        if not m: continue
        key, val = m.groups()
        if len(val) >= 2 and val[0] == val[-1] and val[0] in "\"'": val = val[1:-1]
        else: val = re.split(r"\s+#", val, maxsplit=1)[0]   # inline comment after an unquoted value
        out[key] = val
    return out

def load_env(paths=None):
    """Sets variables from the first .env files found; returns the names it set (never their values)."""
    paths = paths or [os.path.join(HERE, ".env"), os.path.join(os.getcwd(), ".env")]
    done, seen = [], set()
    for p in paths:
        rp = os.path.realpath(p)
        if rp in seen or not os.path.isfile(rp): continue
        seen.add(rp)
        with open(rp, encoding="utf-8-sig") as f: values = parse(f.read())
        for k, v in values.items():
            if v and k not in os.environ: os.environ[k] = v; done.append(k)   # empty = "use the default"
    return done
