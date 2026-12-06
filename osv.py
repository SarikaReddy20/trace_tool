"""Optional: look up known vulnerabilities for dependencies in a LOCAL copy of the OSV database (no internet at analysis time).
Build / refresh the database once (the only step that needs internet):
    python -m trace_tool.osv --update                    # downloads npm + PyPI dumps from osv.dev's public bucket
    python -m trace_tool.osv --from-zip npm.zip PyPI.zip # or build from all.zip files copied over by hand (fully offline)
Database: ~/.trace_tool/osv.sqlite (override with --osv-db or TRACE_OSV_DB). Fails soft."""
import argparse, json, os, re, sqlite3, sys, tempfile, time, urllib.request, zipfile

ECOS = ("npm", "PyPI")
DUMP_URL = "https://osv-vulnerabilities.storage.googleapis.com/{eco}/all.zip"
DEFAULT_DB = os.environ.get("TRACE_OSV_DB") or os.path.join(os.path.expanduser("~"), ".trace_tool", "osv.sqlite")

def pkg_key(eco, name): return re.sub(r"[-_.]+", "-", name).lower() if eco == "PyPI" else name.lower()

def vkey(v):
    """Approximate semver/PEP 440 ordering: numeric release parts, then pre-releases (a/b/rc/alpha/dev...) before the final release."""
    v = v.strip().lstrip("vV=").split("+")[0]
    m = re.match(r"^(\d+(?:\.\d+)*)(.*)$", v)
    if not m: return ((0,), 0, v)
    rel = tuple(int(x) for x in m.group(1).split(".")); rel = rel + (0,) * (4 - len(rel))
    rest = m.group(2).strip(".-_")
    if not rest: return (rel, 1, "")
    if re.match(r"^(post|r|rev)", rest, re.I): return (rel, 2, rest)
    return (rel, 0, rest)

def affected(version, aff):
    """True if `version` is affected according to one OSV `affected` entry (explicit versions list or SEMVER/ECOSYSTEM ranges)."""
    if version in aff.get("versions", []): return True
    k = vkey(version)
    for r in aff.get("ranges", []):
        if r.get("type") not in ("SEMVER", "ECOSYSTEM"): continue
        lo = None
        for ev in r.get("events", []):
            if "introduced" in ev: lo = (0,) if ev["introduced"] == "0" else vkey(ev["introduced"])
            elif lo is not None and "fixed" in ev:
                if (lo == (0,) or k >= lo) and k < vkey(ev["fixed"]): return True
                lo = None
            elif lo is not None and "last_affected" in ev:
                if (lo == (0,) or k >= lo) and k <= vkey(ev["last_affected"]): return True
                lo = None
        if lo is not None and (lo == (0,) or k >= lo): return True
    return False

def build_db(zips, db=DEFAULT_DB):
    """zips: {eco: path to that ecosystem's all.zip}. Rebuilds the tables for those ecosystems."""
    os.makedirs(os.path.dirname(os.path.abspath(db)), exist_ok=True)
    con = sqlite3.connect(db)
    con.execute("CREATE TABLE IF NOT EXISTS vulns (eco TEXT, name TEXT, id TEXT, aliases TEXT, affected TEXT)")
    con.execute("CREATE INDEX IF NOT EXISTS ix_pkg ON vulns (eco, name)")
    con.execute("CREATE TABLE IF NOT EXISTS meta (eco TEXT PRIMARY KEY, built TEXT, records INTEGER)")
    for eco, path in zips.items():
        con.execute("DELETE FROM vulns WHERE eco = ?", (eco,)); rows = []; n = 0
        with zipfile.ZipFile(path) as z:
            for fn in z.namelist():
                if not fn.endswith(".json"): continue
                try: v = json.loads(z.read(fn))
                except ValueError: continue  # a malformed advisory in the dump is skipped, the rest still loads  # nosec B112
                if v.get("withdrawn"): continue
                n += 1
                for a in v.get("affected", []):
                    p = a.get("package", {})
                    if p.get("ecosystem") != eco or not p.get("name"): continue
                    rows.append((eco, pkg_key(eco, p["name"]), v["id"], json.dumps(v.get("aliases", [])),
                                 json.dumps({"versions": a.get("versions", []), "ranges": a.get("ranges", [])})))
                if len(rows) > 5000: con.executemany("INSERT INTO vulns VALUES (?,?,?,?,?)", rows); rows = []
        con.executemany("INSERT INTO vulns VALUES (?,?,?,?,?)", rows)
        con.execute("INSERT OR REPLACE INTO meta VALUES (?,?,?)", (eco, time.strftime("%Y-%m-%d"), n))
        print(f"[osv] {eco}: {n} advisories")
    con.commit(); con.close()

def update(db=DEFAULT_DB, ecos=ECOS):
    tmp = tempfile.mkdtemp(); zips = {}
    for eco in ecos:
        p = os.path.join(tmp, f"{eco}.zip"); print(f"[osv] downloading {eco} dump ...")
        urllib.request.urlretrieve(DUMP_URL.format(eco=eco), p); zips[eco] = p  # fixed https URL  # nosec B310
    try: build_db(zips, db)
    finally:
        for p in zips.values(): os.remove(p)
        os.rmdir(tmp)

def lookup(pkgs, db=None):
    db = db or DEFAULT_DB
    if not os.path.isfile(db):
        print(f"[osv] lookup skipped: no local database at {db} (build it once with: python -m trace_tool.osv --update)"); return {}
    out = {}
    try:
        con = sqlite3.connect(db)
        for p in pkgs:
            m = re.search(r"\d+(\.\d+)*", p["version"] or "")
            if not m or p["version"].startswith(("^", "~", ">", "<", "*")) and not re.match(r"^[\^~]\d", p["version"]): continue
            ver = m.group(0)   # ^1.2.3 / ~1.2.3 -> lowest allowed version (approximation; no lockfile resolution)
            ids = [vid for vid, aff in con.execute("SELECT id, affected FROM vulns WHERE eco = ? AND name = ?", (p["eco"], pkg_key(p["eco"], p["name"])))
                   if affected(ver, json.loads(aff))]
            if ids: out[p["name"]] = sorted(set(ids))
        con.close()
    except Exception as e:
        print(f"[osv] lookup skipped: {type(e).__name__}: {e}"); return {}
    return out

def main(argv=None):
    ap = argparse.ArgumentParser(prog="trace_tool.osv", description="Build or refresh the local OSV vulnerability database used by --osv")
    g = ap.add_mutually_exclusive_group(required=True)
    g.add_argument("--update", action="store_true", help="download npm + PyPI dumps (needs internet once) and rebuild")
    g.add_argument("--from-zip", nargs="+", metavar="ZIP", help="build from local all.zip files; ecosystem taken from the file name (npm*.zip, PyPI*.zip)")
    g.add_argument("--info", action="store_true", help="show what the local database contains")
    ap.add_argument("--osv-db", default=DEFAULT_DB)
    a = ap.parse_args(argv)
    if a.update: update(a.osv_db)
    elif a.from_zip:
        zips = {}
        for p in a.from_zip:
            eco = next((e for e in ECOS if os.path.basename(p).lower().startswith(e.lower())), None)
            if not eco: sys.exit(f"cannot tell ecosystem of {p}; name it npm.zip or PyPI.zip")
            zips[eco] = p
        build_db(zips, a.osv_db)
    if os.path.isfile(a.osv_db):
        con = sqlite3.connect(a.osv_db)
        for eco, built, n in con.execute("SELECT eco, built, records FROM meta"): print(f"[osv] {a.osv_db}: {eco} {n} advisories (built {built})")
        con.close()
    else: print(f"[osv] no database at {a.osv_db}")

if __name__ == "__main__": main()
