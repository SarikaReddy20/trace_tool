"""
Objective 1 (part 1): Tree-sitter based extraction of components, APIs (entrypoints), databases,
authentication, dependencies, data flows and security signals from a JavaScript/Node or Python repo.

Design: parse every source file -> index functions -> resolve route registrations to handler
functions -> build a call graph -> propagate user-input ("taint-lite") through assignments and call
arguments -> classify calls into data-flow facts and security signals, each with file:line evidence.
"""
import os, re, json, warnings
from dataclasses import dataclass, field
from tree_sitter import Language, Parser
import tree_sitter_javascript as _tsjs
import tree_sitter_python as _tspy

PARSERS = {"js": Parser(Language(_tsjs.language())), "py": Parser(Language(_tspy.language()))}
EXT = {".js": "js", ".jsx": "js", ".mjs": "js", ".cjs": "js", ".py": "py"}
SKIP_DIRS = {"node_modules", "bower_components", ".git", "dist", "build", "out", "venv", ".venv", "env",
             "__pycache__", "vendor", "coverage", "public", "static", "assets", "test", "tests", "spec",
             "__tests__", "e2e", "docs", "doc", "migrations", "site-packages", ".tox", "target", "third_party"}
TPL_EXT = {".html", ".ejs", ".pug", ".jade", ".hbs", ".njk"}

# ----------------------------------------------------------------------------- vocab
DB_LIBS = {"mongodb": "mongodb", "mongoose": "mongodb", "pymongo": "mongodb", "mysql": "mysql", "mysql2": "mysql",
           "pymysql": "mysql", "MySQLdb": "mysql", "pg": "postgres", "pg-promise": "postgres", "psycopg2": "postgres",
           "psycopg": "postgres", "sequelize": "sql", "knex": "sql", "typeorm": "sql", "sqlalchemy": "sql",
           "flask_sqlalchemy": "sql", "peewee": "sql", "sqlite3": "sqlite", "better-sqlite3": "sqlite",
           "redis": "redis", "ioredis": "redis", "mssql": "mssql", "tedious": "mssql", "cx_Oracle": "oracle"}
AUTH_LIBS = {"passport": "passport", "jsonwebtoken": "jwt", "express-jwt": "jwt", "express-session": "session",
             "cookie-session": "session", "bcrypt": "password-hash", "bcryptjs": "password-hash",
             "bcrypt-nodejs": "password-hash", "argon2": "password-hash", "scrypt": "password-hash",
             "basic-auth": "basic-auth", "oauth": "oauth", "oauth2-server": "oauth", "flask_login": "session-login",
             "flask_jwt_extended": "jwt", "jwt": "jwt", "flask_httpauth": "http-auth", "passlib": "password-hash",
             "authlib": "oauth", "flask_security": "session-login", "itsdangerous": "signed-token"}
HASH_LIBS = {"bcrypt", "bcryptjs", "bcrypt-nodejs", "argon2", "scrypt", "passlib"}
HARDEN = {"helmet": "helmet", "csurf": "csrf", "csrf": "csrf", "lusca": "csrf", "csrf-csrf": "csrf", "flask_wtf": "csrf",
          "express-rate-limit": "rate_limit", "rate-limiter-flexible": "rate_limit", "express-slow-down": "rate_limit",
          "flask_limiter": "rate_limit", "morgan": "logging", "winston": "logging", "bunyan": "logging",
          "pino": "logging", "log4js": "logging", "logging": "logging", "loguru": "logging", "structlog": "logging",
          "cors": "cors", "flask_cors": "cors", "joi": "validation", "express-validator": "validation",
          "validator": "validation", "ajv": "validation", "celebrate": "validation", "marshmallow": "validation",
          "pydantic": "validation", "wtforms": "validation", "https": "tls", "tls": "tls", "http2": "tls", "ssl": "tls"}
TRACKING_LIBS = {"google-analytics", "universal-analytics", "mixpanel", "analytics-node", "amplitude", "segment",
                 "@sentry/node", "sentry_sdk", "newrelic", "hotjar", "posthog"}

DATA_TAGS = {
    "credentials": r"passw(or)?d|passwd|\bpwd\b|credential",
    "secret": r"secret|api[_-]?key|private[_-]?key|session[_-]?id|\btoken\b",  # detection regex, not a credential  # nosec B105
    "pii": r"e-?mail|phone|address|\bssn\b|social[_-]?sec|\bdob\b|birth|first[_-]?name|last[_-]?name|full[_-]?name|zip|passport|national[_-]?id|\btax",
    "financial": r"credit[_-]?card|card[_-]?number|\bcvv\b|\biban\b|account[_-]?number|salary|\bbank|payment|balance|invoice",
    "health": r"diagnos|medical|\bhealth|patient|prescription",
    "identifier": r"user[_-]?name|user[_-]?id|\buid\b|\blogin\b",
}
DATA_RE = {k: re.compile(v, re.I) for k, v in DATA_TAGS.items()}
SECRET_NAME = re.compile(r"(secret|passw(or)?d|api[_-]?key|private[_-]?key|\bsalt\b|cookie[_-]?secret|auth[_-]?token|access[_-]?token)", re.I)
SECRET_SKIP = re.compile(r"(field|label|placeholder|text|url|path|error|message|regex|pattern|required|type|name$)", re.I)

HTTP = {"get", "post", "put", "delete", "patch", "all"}
NOISE = {"get", "set", "post", "put", "delete", "index", "init", "constructor", "callback", "next", "done", "render",
         "log", "error", "then", "catch", "map", "filter", "forEach", "push", "send", "end", "json", "main", "run",
         "start", "stop", "close", "open", "read", "write", "parse", "stringify", "toString", "join", "split"}
EXCL = {"this", "self", "module", "exports", "window", "global", "process", "console", "req", "res", "request", "cls"}
JS_SRC = re.compile(r"\breq\.(body|query|params|headers|cookies|files|file|param)\b|\breq\.get\(")
PY_SRC = re.compile(r"\brequest\.(args|form|json|values|data|files|cookies|headers|get_json|GET|POST|view_args|stream)\b")
SANITIZE = re.compile(r"\b(parseInt|parseFloat|Number|int|float|bool|escape|encodeURIComponent|encodeURI|quote|sanitize\w*|escapeHtml)\s*\([^()]*\)")
JS_FUNC = {"function_declaration", "function_expression", "function", "arrow_function", "method_definition",
           "generator_function_declaration", "generator_function"}
AUTH_MW = re.compile(r"auth|login|loggedin|logged_in|passport|jwt|session|protect|verify|guard|admin|ensure|permission|role|token", re.I)
GLOBAL_AUTH = re.compile(r"authenticate|isAuthenticated|requireAuth|ensureAuth|jwt\(|verifyToken|checkAuth|authMiddleware|protect", re.I)
JS_INLINE_AUTH = re.compile(r"req\.session\.(userId|user)\b(?!\s*=(?!=))|\{[^}]*\b(userId|user)\b[^}]*\}\s*=\s*req\.session|req\.user\b|req\.isAuthenticated|isAuthenticated\(")
PY_INLINE_AUTH = re.compile(r"current_user|session\[['\"](user|uid|logged)|g\.user|get_jwt_identity|request\.authorization|verify_jwt|check_token|decode_token")
AUTHZ = re.compile(r"isAdmin|is_admin|\brole\b|permission|req\.session\.userId\s*[!=]==?|req\.user\.(id|_id)\s*[!=]==?|current_user(\(\))?\.(id|profile)\b|\b(author|owner|user)(_id)?\s*=\s*(g\.)?current_user|ownerId|owner_id|\.owner\b", re.I)
PY_AUTH_DECO = re.compile(r"login_required|jwt_required|token_required|auth(entication)?_required|requires_auth|roles?_required|admin_required|authorize|permission", re.I)
USER_MSG = re.compile(r"(invalid|unknown|incorrect|no such|not found|does(n't| not) exist)[^'\"]{0,20}(user|email|account|login)", re.I)
PASS_MSG = re.compile(r"(invalid|incorrect|wrong)[^'\"]{0,20}password", re.I)
REDOS = re.compile(r"\([^()]*[+*]\)[+*]|\(\.\*\)[+*]")

# ----------------------------------------------------------------------------- helpers
def txt(n): return n.text.decode("utf8", "replace") if n is not None else ""
def line_of(n): return n.start_point[0] + 1
def first_line(n, k=30): return (txt(n).strip().splitlines() or [""])[0].strip()[:k]
def one_line(s, k=80): return " ".join(s.split())[:k]
def walk(n):
    st = [n]
    while st:
        x = st.pop(); yield x; st.extend(reversed(x.children))
def strval(n):
    s = txt(n); m = re.match(r"^[rbfuRBFU]*('''|\"\"\"|'|\"|`)(.*)\1$", s, re.S)
    return m.group(2) if m else s
def tags_of(text):
    return {k for k, r in DATA_RE.items() if r.search(text)}
def module_root(name):
    if name.startswith((".", "/")): return None
    parts = name.split("/")
    return "/".join(parts[:2]) if name.startswith("@") else parts[0].split(".")[0] if "." in parts[0] and not name.startswith("@") and False else parts[0]

@dataclass(eq=False)
class SrcFile:
    rel: str; lang: str; src: bytes; tree: object; lines: list

@dataclass(eq=False)
class Func:
    idx: int; file: str; lang: str; name: str; node: object; params: list
    decos: list = field(default_factory=list)
    calls: list = field(default_factory=list); assigns: list = field(default_factory=list)
    defs: dict = field(default_factory=dict); aug: set = field(default_factory=set)
    tainted: set = field(default_factory=set); final: set = field(default_factory=set)
    is_module: bool = False; _text: str = None; parent: object = None; deco_lines: list = field(default_factory=list)
    @property
    def line(self): return self.node.start_point[0] + 1
    def text(self):
        if self.is_module: return ""
        if self._text is None: self._text = txt(self.node)
        return self._text

class Extraction:
    def __init__(self, repo):
        self.repo = repo; self.name = os.path.basename(os.path.abspath(repo))
        self.files = []; self.funcs = []; self.routes = []; self.signals = []; self.edges = {}
        self.imports = {}; self.pkgs = []; self.fileset = {}; self.raw_bytes = 0; self.repo_text = ""; self.code_text = ""
        self._seen = set()
        self.index = {}; self.by_node = {}; self.hints = {}

    def emit(self, typ, f, node, tainted=False, check=None, snippet=None, **attrs):
        key = (typ, f.file, line_of(node))
        if key in self._seen: return
        self._seen.add(key)
        self.signals.append({"type": typ, "file": f.file, "line": line_of(node), "fid": f.idx, "func": f.name,
                             "snippet": snippet or one_line(txt(node)), "check": check or first_line(node),
                             "tainted": bool(tainted), **attrs})

# ----------------------------------------------------------------------------- file loading
def load_files(ex):
    for root, dirs, fnames in os.walk(ex.repo):
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS and not d.startswith(".")]
        for fn in fnames:
            p = os.path.join(root, fn); ext = os.path.splitext(fn)[1].lower(); rel = os.path.relpath(p, ex.repo)
            if ext in EXT and not re.match(r"(gruntfile|gulpfile|webpack.*|rollup.*|karma.*|jest.*|babel.*|setup)\.", fn, re.I) and not fn.endswith(".min.js") and os.path.getsize(p) < 1_000_000:
                with open(p, "rb") as fh: src = fh.read()
                lang = EXT[ext]
                t0 = PARSERS[lang].parse(src); blank = bytearray(src)
                for n in walk(t0.root_node):
                    if n.type == "comment":
                        for i in range(n.start_byte, n.end_byte):
                            if blank[i] not in (10, 13): blank[i] = 32
                src = bytes(blank)
                ex.files.append(SrcFile(rel, lang, src, PARSERS[lang].parse(src), src.decode("utf8", "replace").splitlines()))
                ex.raw_bytes += len(src)
            elif ext in TPL_EXT and os.path.getsize(p) < 300_000:
                try:
                    with open(p, encoding="utf8", errors="ignore") as fh: ex.repo_text += "\n" + fh.read()
                except OSError as e: warnings.warn(f"skipped template {rel}: {e}")
    for sf in ex.files:
        ex.repo_text += "\n" + sf.src.decode("utf8", "replace"); ex.code_text += "\n" + sf.src.decode("utf8", "replace")
        ex.fileset[sf.rel] = sf

# ----------------------------------------------------------------------------- imports & packages
def extract_imports(sf):
    mods = set()
    for n in walk(sf.tree.root_node):
        if sf.lang == "js":
            if n.type == "call_expression" and txt(n.child_by_field_name("function")) == "require":
                a = n.child_by_field_name("arguments")
                if a is not None and a.named_children and a.named_children[0].type == "string": mods.add(strval(a.named_children[0]))
            elif n.type == "import_statement":
                s = n.child_by_field_name("source")
                if s is not None: mods.add(strval(s))
        else:
            if n.type == "import_statement":
                for c in n.named_children:
                    nm = c.child_by_field_name("name") if c.type == "aliased_import" else c
                    mods.add(txt(nm))
            elif n.type == "import_from_statement":
                mods.add(txt(n.child_by_field_name("module_name")))
    out = set()
    for m in mods:
        if m.startswith("."): continue
        parts = m.split("/") if sf.lang == "js" else m.split(".")
        out.add("/".join(parts[:2]) if m.startswith("@") else parts[0])
        if sf.lang == "py": out.add(m)
    return out

def parse_packages(repo):
    pkgs = []
    for root, dirs, files in os.walk(repo):
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS and not d.startswith(".")]
        depth = os.path.relpath(root, repo).count(os.sep)
        if depth > 2: continue
        for fn in files:
            p = os.path.join(root, fn)
            try:
                if fn == "package.json":
                    with open(p, encoding="utf-8-sig") as fh: j = json.load(fh)
                    for k in ("dependencies",):
                        for n, v in (j.get(k) or {}).items(): pkgs.append({"name": n, "version": str(v), "eco": "npm", "file": os.path.relpath(p, repo)})
                elif re.match(r"requirements.*\.txt$", fn):
                    with open(p, encoding="utf8", errors="ignore") as fh: lines = fh.read().splitlines()
                    for ln in lines:
                        ln = ln.split("#")[0].strip()
                        m = re.match(r"^([A-Za-z0-9_.\-]+)\s*(?:\[.*\])?\s*(==|>=|<=|~=|>|<)?\s*([\w.\-*]+)?", ln)
                        if m and ln and not ln.startswith("-"):
                            pkgs.append({"name": m.group(1), "version": (m.group(2) or "") + (m.group(3) or ""), "eco": "PyPI", "file": os.path.relpath(p, repo)})
            except (OSError, ValueError, AttributeError) as e: warnings.warn(f"skipped unreadable manifest {os.path.relpath(p, repo)}: {e}")
    return pkgs

# ----------------------------------------------------------------------------- functions
def js_name(n):
    t = n.type
    if t in ("function_declaration", "generator_function_declaration", "method_definition"):
        return txt(n.child_by_field_name("name")) or None
    p = n.parent
    if p is None: return None
    if p.type == "variable_declarator" and p.child_by_field_name("value") == n: return txt(p.child_by_field_name("name"))
    if p.type == "assignment_expression" and p.child_by_field_name("right") == n:
        ids = re.findall(r"[\w$]+", txt(p.child_by_field_name("left"))); return ids[-1] if ids else None
    if p.type == "pair" and p.child_by_field_name("value") == n: return strval(p.child_by_field_name("key"))
    if p.type == "arguments" and p.parent is not None and p.parent.type == "call_expression":
        m = re.findall(r"[\w$]+", txt(p.parent.child_by_field_name("function")))
        if m and m[-1] in HTTP | {"use"}: return f"<inline:{line_of(n)}>"
    return None

def js_params(n):
    ps = n.child_by_field_name("parameters")
    if ps is None:
        p = n.child_by_field_name("parameter"); return [txt(p)] if p is not None else []
    out = []
    for c in ps.named_children:
        if c.type == "comment": continue
        out.append(txt(c) if c.type == "identifier" else txt(c.child_by_field_name("left")) if c.type == "assignment_pattern" else "")
    return out

def py_params(n):
    ps = n.child_by_field_name("parameters"); out = []
    for c in (ps.named_children if ps is not None else []):
        if c.type == "identifier": nm = txt(c)
        elif c.type in ("typed_parameter", "list_splat_pattern", "dictionary_splat_pattern"):
            ids = [x for x in c.children if x.type == "identifier"]; nm = txt(ids[0]) if ids else ""
        elif c.type in ("default_parameter", "typed_default_parameter"): nm = txt(c.child_by_field_name("name"))
        else: nm = ""
        if nm not in ("self", "cls"): out.append(nm)
    return out

def build_funcs(ex, sf):
    mod = Func(len(ex.funcs), sf.rel, sf.lang, "<module>", sf.tree.root_node, [], is_module=True)
    ex.funcs.append(mod)
    isf = JS_FUNC if sf.lang == "js" else {"function_definition"}
    callt = {"call_expression", "new_expression"} if sf.lang == "js" else {"call"}
    asst = {"variable_declarator", "assignment_expression", "augmented_assignment_expression"} if sf.lang == "js" else {"assignment", "augmented_assignment"}
    stack = [(sf.tree.root_node, mod)]
    while stack:
        n, cur = stack.pop()
        if n.type in isf:
            nm = js_name(n) if sf.lang == "js" else txt(n.child_by_field_name("name"))
            if nm:
                f = Func(len(ex.funcs), sf.rel, sf.lang, nm, n, js_params(n) if sf.lang == "js" else py_params(n))
                if sf.lang == "py" and n.parent is not None and n.parent.type == "decorated_definition":
                    f.decos = [txt(c) for c in n.parent.children if c.type == "decorator"]
                    f.deco_lines = [line_of(c) for c in n.parent.children if c.type == "decorator"]
                f.parent = cur if not cur.is_module else None
                ex.funcs.append(f); ex.by_node[n.id] = f; cur = f
                ex.index.setdefault(nm, []).append(f)
        if n.type in callt: cur.calls.append(n)
        elif n.type in asst:
            cur.assigns.append(n)
            l = n.child_by_field_name("name") or n.child_by_field_name("left")
            r = n.child_by_field_name("value") or n.child_by_field_name("right")
            if l is not None and l.type == "identifier":
                if "augmented" in n.type: cur.aug.add(txt(l))
                elif r is not None: cur.defs.setdefault(txt(l), []).append(r)
        for c in reversed(n.children): stack.append((c, cur))

def norm(x): return re.sub(r"\W", "", x.lower())

def build_hints(ex):
    """variable -> module stem, from `x = require('./m')` and `y = new X()` (resolves ambiguous method names)."""
    for sf in ex.files:
        if sf.lang != "js": continue
        h = {}
        for _ in range(2):
            for n in walk(sf.tree.root_node):
                if n.type != "variable_declarator": continue
                nm, v = txt(n.child_by_field_name("name")), n.child_by_field_name("value")
                if v is None: continue
                if v.type == "member_expression" and v.child_by_field_name("object") is not None: v = v.child_by_field_name("object")   # require("x").Name
                if v.type == "call_expression" and txt(v.child_by_field_name("function")) == "require":
                    a = call_info(v)["args"]
                    if a and a[0].type == "string": h[nm] = norm(os.path.splitext(os.path.basename(strval(a[0])))[0])
                elif v.type == "new_expression":
                    k = txt(v.child_by_field_name("constructor"))
                    if k in h: h[nm] = h[k]
        ex.hints[sf.rel] = h

def lookup(ex, name, file, recv=None):
    c = ex.index.get(name, [])
    if len(c) > 1 and recv:
        stem = ex.hints.get(file, {}).get((re.findall(r"[\w$]+", recv) or [""])[0])
        if stem:
            m = [f for f in c if norm(os.path.splitext(os.path.basename(f.file))[0]) == stem]
            if m: return m[0]
    same = [f for f in c if f.file == file]
    return same[0] if same else (c[0] if len(c) == 1 else None)

def call_info(n):
    fn = n.child_by_field_name("function") or n.child_by_field_name("constructor")
    an = n.child_by_field_name("arguments")
    args = [c for c in (an.named_children if an is not None else []) if c.type != "comment"]
    ft = txt(fn); m = re.match(r"^(.*)\.([\w$]+)\s*$", ft, re.S)
    recv, method = (m.group(1), m.group(2)) if m else ("", ft if re.fullmatch(r"[\w$]+", ft) else "")
    return {"n": n, "ft": ft, "recv": recv, "method": method, "args": args}

# ----------------------------------------------------------------------------- taint-lite
def left_names(n):
    if n is None: return []
    if n.type == "identifier": return [txt(n)]
    if n.type in ("object_pattern", "array_pattern", "pattern_list", "tuple_pattern", "list_pattern"):
        return [txt(x) for x in walk(n) if x.type in ("identifier", "shorthand_property_identifier_pattern")]
    m = re.match(r"[A-Za-z_$][\w$]*", txt(n)); return [m.group(0)] if m else []

def is_tainted(text, names, lang):
    t = SANITIZE.sub("", text)
    if (JS_SRC if lang == "js" else PY_SRC).search(t): return True
    return any(re.search(r"(?<![\w$.])" + re.escape(x) + r"(?![\w$])", t) for x in names if x and x not in EXCL)

def propagate(f):
    cur = set(f.tainted)
    for _ in range(3):
        for a in f.assigns:
            l = a.child_by_field_name("name") or a.child_by_field_name("left")
            r = a.child_by_field_name("value") or a.child_by_field_name("right")
            if r is not None and is_tainted(txt(r), cur, f.lang): cur.update(left_names(l))
    return cur

def is_dyn(n, f, depth=0):
    if n is None: return False
    t = n.type
    if t == "identifier" and depth < 2:
        nm = txt(n)
        if nm in f.aug: return True
        d = f.defs.get(nm, [])
        return is_dyn(d[-1], f, depth + 1) if d else False
    nonlit = lambda x: any(y.type in ("identifier", "member_expression", "call_expression", "subscript_expression", "attribute", "call", "subscript") for y in walk(x))
    if f.lang == "js":
        if t == "template_string": return any(c.type == "template_substitution" for c in n.children)
        if t == "binary_expression": return txt(n.child_by_field_name("operator")) == "+" and nonlit(n)
        if t == "parenthesized_expression": return any(is_dyn(c, f, depth) for c in n.named_children)
    else:
        if t == "string": return any(c.type == "interpolation" for c in n.children)
        if t == "binary_operator": return txt(n.child_by_field_name("operator")) in ("+", "%") and nonlit(n)
        if t == "call": return txt(n.child_by_field_name("function")).endswith(".format")
        if t == "parenthesized_expression": return any(is_dyn(c, f, depth) for c in n.named_children)
    return False

def resolved_text(n, f):
    if n is not None and n.type == "identifier":
        d = f.defs.get(txt(n), [])
        if d: return txt(d[-1]) + " " + txt(n)
    return txt(n)

# ----------------------------------------------------------------------------- routes
def find_routes(ex):
    for f in ex.funcs:
        if f.lang == "js":
            for c in f.calls:
                if c.type != "call_expression": continue
                ci = call_info(c)
                if ci["method"] in HTTP and len(ci["args"]) >= 2 and ci["args"][0].type in ("string", "template_string"):
                    path = strval(ci["args"][0])
                    if path.startswith("/") or path == "*":
                        ex.routes.append({"method": ci["method"].upper(), "path": path, "file": f.file, "line": line_of(c),
                                          "mw": [txt(a) for a in ci["args"][1:-1]], "handler_node": ci["args"][-1],
                                          "snippet": one_line(txt(c), 70), "check": first_line(c), "reg_func": f})
        else:
            for di, d in enumerate(f.decos):
                m = re.match(r"^@\s*[\w.]+\.(route|get|post|put|delete|patch)\s*\((.*)\)\s*$", d.strip(), re.S)
                if not m: continue
                verb, a = m.group(1), m.group(2); ps = re.search(r"""['"]([^'"]*)['"]""", a)
                if not ps: continue
                ms = re.search(r"methods\s*=\s*[\[(](.*?)[\])]", a, re.S)
                methods = [x.upper() for x in re.findall(r"""['"](\w+)['"]""", ms.group(1))] if ms else (["GET"] if verb == "route" else [verb.upper()])
                ex.routes.append({"method": ",".join(methods), "path": ps.group(1), "file": f.file, "line": f.deco_lines[di],
                                  "mw": [x for x in f.decos if x.strip() != d.strip()], "handler_node": f.node,
                                  "snippet": one_line(d, 70), "check": one_line(d, 30), "reg_func": f})

def resolve_handler(ex, node, file):
    if node.id in ex.by_node: return ex.by_node[node.id]
    if node.type in ("identifier", "member_expression"):
        ids = re.findall(r"[\w$]+", txt(node)); return lookup(ex, ids[-1], file, txt(node)) if ids else None
    if node.type in ("call_expression", "call"):
        for a in call_info(node)["args"]:
            r = resolve_handler(ex, a, file)
            if r: return r
    return None

# ----------------------------------------------------------------------------- call graph + taint fixpoint
def build_edges(ex):
    for f in ex.funcs:
        out = []
        for c in f.calls:
            ci = call_info(c); nm = ci["method"]
            if not nm or nm in NOISE: continue
            g = lookup(ex, nm, f.file, ci["recv"])
            if g is not None and g is not f: out.append((g, ci))
        ex.edges[f.idx] = out

def taint_fixpoint(ex):
    for r in ex.routes:
        h = resolve_handler(ex, r["handler_node"], r["file"]); r["handler"] = h
        if h is not None and h.lang == "py": h.tainted.update(p for p in h.params if p)
    for _ in range(4):
        changed = False
        for f in ex.funcs:
            loc = propagate(f)
            for g, ci in ex.edges[f.idx]:
                for i, a in enumerate(ci["args"]):
                    if i < len(g.params) and g.params[i] and g.params[i] not in g.tainted and is_tainted(txt(a), loc, f.lang):
                        g.tainted.add(g.params[i]); changed = True
        if not changed: break
    for f in ex.funcs: f.final = propagate(f) | (f.parent.final if f.parent is not None else set())

# ----------------------------------------------------------------------------- classification
JS_DB_RECV = re.compile(r"(db|col|collection|model|sequelize|knex|pool|conn|client|cursor|connection|repo)", re.I)
DAO_RECV = re.compile(r"DAO|Dao|dao")

def resolve_table(f, recv, ft):
    m = re.search(r"collection\(\s*[\"'](\w+)", ft + " " + recv)
    if m: return m.group(1)
    root = (re.findall(r"[\w$]+", recv) or [""])[-1]; g = f
    while g is not None:
        for d in g.defs.get(root, []):
            m = re.search(r"collection\(\s*[\"'](\w+)", txt(d))
            if m: return m.group(1)
        g = g.parent
    return root or "?"
SQL_TABLE = re.compile(r"\b(?:from|into|update|join)\s+[`\"'\[]?([A-Za-z_]\w*)", re.I)
def sql_table(text):
    """Table named in a raw SQL string (SELECT .. FROM t / INSERT INTO t / UPDATE t), else None."""
    m = SQL_TABLE.search(text) if re.search(r"\b(select|insert|update|delete)\b", text, re.I) else None
    return m.group(1) if m else None
JS_DB_M = {"query", "execute", "find", "findone", "findbyid", "findoneandupdate", "findbyidandupdate", "findoneanddelete",
           "updateone", "updatemany", "update", "insertone", "insertmany", "insert", "save", "remove", "deleteone",
           "deletemany", "delete", "create", "aggregate", "count", "countdocuments", "raw", "findall", "bulkcreate", "destroy"}
WRITE_M = {"insertone", "insertmany", "insert", "save", "update", "updateone", "updatemany", "findoneandupdate", "findbyidandupdate",
           "remove", "deleteone", "deletemany", "delete", "create", "bulkcreate", "destroy", "findoneanddelete", "add", "commit", "merge"}
PY_DB_RECV = re.compile(r"(cur|cursor|conn|connection|db|session|engine|sql|database|mysql|pg|sqlite)", re.I)
PY_DB_M = {"execute", "executemany", "executescript", "raw"}
PY_ORM_RECV = re.compile(r"(\.query$|\.objects$|^session$|^db\.session$)")
PY_ORM_M = {"filter", "filter_by", "get", "all", "first", "one", "delete", "update", "add", "commit", "count", "order_by", "join"}
HTTPLIBS = {"axios", "http", "https", "request", "superagent", "got", "needle", "fetch", "rp", "unirest"}
# URL literal that pins scheme + host before any interpolation: input can only reach the path/query, so it is not SSRF
FIXED_HOST = re.compile(r"""^\s*f?[`'"]https?://[\w.\-]+(:\d+)?([/?#`'"]|$)""")
# randomness feeding a security value ("tokenizer" / "max_tokens" in ML code and SQLAlchemy's db.session are not secrets);
# a seeded random.Random(seed) instance is reproducible sampling, never a secret
SEC_VALUE = re.compile(r"token(?!i[sz]|s\b)|session_?id|password|passwd|\botp\b|nonce|secret|\bsalt\b|api_?key|reset_?code|csrf", re.I)
# the handler validates the redirect target (same-host / relative-path check), so it is not an open redirect
REDIRECT_GUARD = re.compile(r"""\.netloc\b|is_safe_url|url_has_allowed_host|isSafeUrl|isSafeRedirect|is_safe_redirect|(startswith|startsWith)\(\s*['"]/['"]""")
JWT_EXP = re.compile(r"""\bexp\s*:|['"]exp['"]\s*:""")   # expiry set in the payload instead of the expiresIn option
PY_HTTP = re.compile(r"^(requests|httpx|urllib\.request|urllib2|urllib3|aiohttp)\.\w+$|^urlopen$|^urllib\.request\.urlopen$")

def scan_func(ex, f):
    lang = f.lang; imp = ex.imports.get(f.file, set()); ftext = f.text()
    fl = f.final; scope_tags = lambda c: tags_of(ftext if not f.is_module else txt(c))
    taint = lambda n: is_tainted(resolved_text(n, f), fl, lang)
    for c in f.calls:
        ci = call_info(c); m = ci["method"]; ml = m.lower(); recv = ci["recv"]; ft = ci["ft"]; args = ci["args"]
        a0 = args[0] if args else None; atext = " ".join(txt(a) for a in args); ex_ = ex.emit
        anytaint = any(taint(a) for a in args)
        if lang == "js":
            if (ft in ("exec", "execSync", "spawn", "spawnSync", "execFile", "execFileSync") or recv.endswith("child_process")) and "child_process" in imp:
                ex_("cmd-exec", f, c, tainted=anytaint, dynamic=any(is_dyn(a, f) for a in args)); continue
            if ft == "eval" or (ft == "Function" and c.type == "new_expression") or m in ("runInNewContext", "runInThisContext", "runInContext") or (m == "eval" and recv):
                ex_("code-eval", f, c, tainted=anytaint); continue
            if m in ("unserialize", "deserialize"):
                ex_("deser", f, c, tainted=anytaint); continue
            if (JS_DB_RECV.search(recv) or (re.fullmatch(r"[A-Z]\w+", recv or "") and {"mongoose", "sequelize"} & imp)) and ml in JS_DB_M and not DAO_RECV.search(recv):
                table = (sql_table(resolved_text(a0, f)) if a0 is not None else None) or resolve_table(f, recv, ft)
                wr = ml in WRITE_M or bool(a0 is not None and a0.type == "string" and re.match(r"\s*(insert|update|delete)", strval(a0), re.I))
                ex_("db-access", f, c, tainted=anytaint, rw="write" if wr else "read", table=table, tags=sorted(scope_tags(c)), method=m)
                if a0 is not None and is_dyn(a0, f) and ml in ("query", "execute", "raw"):
                    ex_("sqli", f, c, tainted=taint(a0) or any(taint(a) for a in args), dynamic=True)
                for p in (x for a in args for x in walk(a) if x.type == "pair"):
                    if "$where" in txt(p.child_by_field_name("key")) and is_dyn(p.child_by_field_name("value"), f):
                        ex_("nosqli", f, p, tainted=taint(p.child_by_field_name("value")), dynamic=True)
                continue
            if (recv in HTTPLIBS and ml in ("get", "post", "put", "delete", "patch", "request", "head")) or ft in ("fetch", "needle", "request", "axios", "got", "superagent"):
                url = resolved_text(a0, f) if a0 is not None else ""
                host = re.search(r"https?://([\w.\-:]+)", url); plain = bool(re.search(r"['\"`]http://(?!localhost|127\.)", url))
                ex_("http-out", f, c, tainted=taint(a0) if a0 is not None else False, host=host.group(1) if host else "dynamic", plaintext=plain,
                    lib=recv or ft, tags=sorted(scope_tags(c)))
                if a0 is not None and taint(a0) and not FIXED_HOST.match(url): ex_("ssrf", f, c, tainted=True)
                continue
            if (recv in ("fs", "res", "response") or recv.endswith(".fs")) and m in ("readFile", "readFileSync", "createReadStream", "readdir", "readdirSync", "writeFile", "writeFileSync", "appendFile", "createWriteStream", "unlink", "sendFile", "sendfile", "download"):
                if anytaint: ex_("path-write" if m.startswith(("write", "append", "createWrite", "unlink")) else "path-read", f, c, tainted=True)
                continue
            if m == "redirect" and recv in ("res", "response") and args and taint(args[-1]) and not REDIRECT_GUARD.search(f.text()): ex_("open-redirect", f, c, tainted=True); continue
            if recv in ("res", "response") and m in ("send", "write", "end", "json", "render"):
                if re.search(r"\b(err|error|e)\.stack\b", atext): ex_("stack-leak", f, c)
                if m in ("send", "write", "end") and args and taint(a0) and not (a0.type == "identifier" and False): ex_("reflected-output", f, c, tainted=True)
                continue
            if m in ("parseXml", "parseXmlString", "parseFromString") and "noent" in atext: ex_("xxe", f, c, tainted=anytaint); continue
            if m == "createHash" and a0 is not None and re.search(r"md5|sha1", txt(a0), re.I): ex_("weak-hash", f, c, algo=strval(a0)); continue
            if "jwt" in recv.lower() and m == "sign" and "expiresIn" not in atext and not JWT_EXP.search(f.text()): ex_("jwt-weak", f, c, why="no expiry"); continue
            if "jwt" in recv.lower() and m in ("sign", "verify") and re.search(r"['\"]none['\"]", atext): ex_("jwt-weak", f, c, why="alg none"); continue
            if ft in ("session", "cookieSession") and a0 is not None and imp & {"express-session", "cookie-session"}:
                flags = []
                if re.search(r"httpOnly\s*:\s*false", atext): flags.append("httpOnly=false")
                if not re.search(r"secure\s*:\s*true", atext): flags.append("secure-not-set")
                if flags: ex_("session-insecure", f, c, flags=flags)
                continue
            if ft == "cors" and "cors" in imp and (not args or re.search(r"origin\s*:\s*(true|['\"]\*['\"])", atext)): ex_("cors-open", f, c); continue
            if recv == "Math" and m == "random" and SEC_VALUE.search(ftext): ex_("weak-random", f, c)
        else:
            if ft in ("os.system", "os.popen", "commands.getoutput") or re.match(r"^subprocess\.(call|run|Popen|check_output|check_call)$", ft):
                if ft.startswith("os.") or anytaint or "shell=True" in atext: ex_("cmd-exec", f, c, tainted=anytaint, dynamic=any(is_dyn(a, f) for a in args))
                continue
            if ft in ("eval", "exec"): ex_("code-eval", f, c, tainted=anytaint); continue
            if re.match(r"^(pickle|cPickle|marshal|dill|jsonpickle)\.(loads?|decode)$", ft) or (ft == "yaml.load" and not re.search(r"Safe", atext)):
                ex_("deser", f, c, tainted=anytaint); continue
            is_orm = bool(PY_ORM_RECV.search(recv)) and m in PY_ORM_M
            if (PY_DB_RECV.search(recv) and m in PY_DB_M) or (m == "query" and PY_DB_RECV.search(recv)) or is_orm or (ft == "text" and "sqlalchemy" in imp):
                wr = m in WRITE_M or bool(a0 is not None and a0.type == "string" and re.match(r"\s*(insert|update|delete)", strval(a0), re.I))
                ex_("db-access", f, c, tainted=anytaint, rw="write" if wr else "read", table=((sql_table(resolved_text(a0, f)) if a0 is not None else None) or (re.findall(r"\w+", recv) or ["?"])[0]) if not is_orm else (recv.split(".")[0] or "?"), tags=sorted(scope_tags(c)), method=m)
                if a0 is not None and is_dyn(a0, f) and not is_orm and (m in PY_DB_M or ft == "text" or m == "query"):
                    ex_("sqli", f, c, tainted=taint(a0), dynamic=True)
                continue
            if PY_HTTP.match(ft):
                url = resolved_text(a0, f) if a0 is not None else ""
                host = re.search(r"https?://([\w.\-:]+)", url); plain = bool(re.search(r"['\"]http://(?!localhost|127\.)", url))
                ex_("http-out", f, c, tainted=taint(a0) if a0 is not None else False, host=host.group(1) if host else "dynamic", plaintext=plain, lib=ft.split(".")[0], tags=sorted(scope_tags(c)))
                if a0 is not None and taint(a0) and not FIXED_HOST.match(url): ex_("ssrf", f, c, tainted=True)
                if "verify=False" in atext: ex_("tls-verify-off", f, c)
                continue
            if ft == "open" and a0 is not None and taint(a0): ex_("path-write" if re.search(r"""['"][wa]b?\+?['"]""", atext) else "path-read", f, c, tainted=True); continue
            if m in ("send_file", "send_from_directory") and anytaint: ex_("path-read", f, c, tainted=True); continue
            if ft == "redirect" and anytaint and not (a0 is not None and txt(a0).startswith("url_for(")) and not REDIRECT_GUARD.search(f.text()):
                ex_("open-redirect", f, c, tainted=True); continue
            if ft in ("render_template_string", "Markup", "make_response") and anytaint: ex_("reflected-output", f, c, tainted=True, ssti=(ft == "render_template_string")); continue
            if re.match(r"^(hashlib\.)?(md5|sha1)$", ft): ex_("weak-hash", f, c, algo=m); continue
            if ft in ("jwt.decode", "jwt.encode") and (re.search(r"verify\s*=\s*False|verify_signature['\"]?\s*:\s*False", atext) or re.search(r"['\"]none['\"]", atext)): ex_("jwt-weak", f, c, why="verification off / alg none"); continue
            if m == "run" and re.search(r"debug\s*=\s*True", atext): ex_("debug-mode", f, c); continue
            if ft == "CORS" and "flask_cors" in imp and not re.search(r"origins\s*=\s*\[?['\"](?!\*)", atext): ex_("cors-open", f, c); continue
            if re.match(r"^random\.\w+$", ft) and ft not in ("random.Random", "random.seed") and SEC_VALUE.search(ftext): ex_("weak-random", f, c)
    if lang == "py":
        for n in walk(f.node) if not f.is_module else []:
            if n.type == "return_statement" and n.named_children and f.tainted:
                v = n.named_children[0]
                if is_dyn(v, f) and is_tainted(txt(v), fl, lang) and v.type in ("string", "binary_operator", "call"): ex.emit("reflected-output", f, n, tainted=True)

def secret_literal(val, lang):
    if val is None: return None
    if val.type == "string": return val
    if lang == "js" and val.type == "binary_expression" and txt(val.child_by_field_name("operator")) in ("||", "??"):
        r = val.child_by_field_name("right"); return r if r is not None and r.type == "string" else None
    if lang == "py" and val.type == "call" and re.search(r"(environ\.get|getenv)$", txt(val.child_by_field_name("function"))):
        a = [c for c in val.child_by_field_name("arguments").named_children]
        return a[1] if len(a) > 1 and a[1].type == "string" else None
    return None

def scan_file_level(ex, sf):
    """Secrets, credentials in URIs, debug flags, ReDoS regexes - located by position, attributed to the narrowest function."""
    fns = [f for f in ex.funcs if f.file == sf.rel]
    def owner(n):
        best = fns[0]
        for f in fns[1:]:
            if f.node.start_byte <= n.start_byte and n.end_byte <= f.node.end_byte:
                if best.is_module or (f.node.end_byte - f.node.start_byte) < (best.node.end_byte - best.node.start_byte): best = f
        return best
    for n in walk(sf.tree.root_node):
        t = n.type; name = val = None
        if sf.lang == "js":
            if t == "pair":
                name, val = txt(n.child_by_field_name("key")), n.child_by_field_name("value")
                if "$where" in name:
                    o = owner(n)
                    if is_dyn(val, o): ex.emit("nosqli", o, n, tainted=is_tainted(resolved_text(val, o), o.final, "js"), dynamic=True); continue
            elif t == "variable_declarator": name, val = txt(n.child_by_field_name("name")), n.child_by_field_name("value")
            elif t == "assignment_expression": name, val = txt(n.child_by_field_name("left")), n.child_by_field_name("right")
            elif t == "regex" and REDOS.search(txt(n)): ex.emit("redos", owner(n), n); continue
        else:
            if t == "assignment": name, val = txt(n.child_by_field_name("left")), n.child_by_field_name("right")
            if t == "assignment" and re.search(r"(^|\.|\[['\"])(DEBUG|debug)", name or "") and val is not None and txt(val) == "True": ex.emit("debug-mode", owner(n), n); continue
            if t == "assignment" and re.search(r"SESSION_COOKIE_(SECURE|HTTPONLY)", name or "") and val is not None and txt(val) == "False": ex.emit("session-insecure", owner(n), n, flags=[name]); continue
        lit = secret_literal(val, sf.lang) if name and SECRET_NAME.search(name or "") and not SECRET_SKIP.search(name or "") else None
        if lit is not None:
            v = strval(lit)
            if len(v) >= 6 and not re.match(r"^(\$\{|process\.env|%\()", v):
                ident = (re.findall(r"[\w$]+", name) or [name])[-1]
                ex.emit("hardcoded-secret", owner(n), n, snippet=f"{one_line(name, 40)} = \"***\"", check=ident)
        elif t in ("string", "template_string"):
            if re.search(r"\w+://[^/\s:@'\"]+:[^@\s/'\"]+@", txt(n)):
                ex.emit("cred-uri", owner(n), n, snippet=re.sub(r":[^@/\s:]+@", ":***@", one_line(txt(n))), check=re.sub(r":[^@/\s:]+@.*", "", one_line(txt(n), 25)))

# ----------------------------------------------------------------------------- route annotation
def annotate_routes(ex):
    use_calls = {}
    for f in ex.funcs:
        if f.lang == "js":
            for c in f.calls:
                if c.type == "call_expression":
                    ci = call_info(c)
                    if ci["method"] == "use" and len(ci["args"]) == 1 and GLOBAL_AUTH.search(txt(ci["args"][0])) and "session(" not in txt(ci["args"][0]) and "initialize" not in txt(ci["args"][0]):
                        use_calls.setdefault(f.file, []).append((line_of(c), txt(ci["args"][0])))
        else:
            if any("before_request" in d for d in f.decos) and re.search(r"session|token|login|auth", f.text(), re.I): use_calls.setdefault(f.file, []).append((0, "before_request"))
    for r in ex.routes:
        h = r["handler"]; htext = h.text() if h else ""
        lang = h.lang if h else ("py" if r["file"].endswith(".py") else "js")
        auth = [m for m in r["mw"] if (AUTH_MW.search(m) if lang == "js" else PY_AUTH_DECO.search(m))]
        if lang == "js" and not auth and JS_INLINE_AUTH.search(htext): auth = ["inline-session-check"]
        if lang == "py":
            if h is not None and re.search(r"Depends\(.*(auth|user|token|current)", txt(h.node.child_by_field_name("parameters")), re.I): auth.append("Depends(auth)")
            if not auth and PY_INLINE_AUTH.search(htext): auth = ["inline-check"]
        for ln, nm in use_calls.get(r["file"], []):
            if ln < r["line"] and not auth: auth = [f"global:{one_line(nm, 25)}"]
        r["auth"] = [one_line(a, 30).lstrip("@") for a in auth] or ["none"]
        r["authz"] = bool(AUTHZ.search(htext))

def run_login_enum(ex):
    for r in ex.routes:
        h = r.get("handler")
        if h and re.search(r"login|signin|authenticate", r["path"], re.I) and "POST" in r["method"]:
            sf = ex.fileset[h.file]; um = pm = None
            for i, ln in enumerate(sf.lines):
                u, p = bool(USER_MSG.search(ln)), bool(PASS_MSG.search(ln))
                if not re.search(r"['\"]", ln): continue
                if u and not p and um is None: um = i
                if p and not u and pm is None: pm = i
            if um is not None and pm is not None and um != pm:
                fk = ("user-enum", h.file, um + 1)
                if fk not in ex._seen:
                    ex._seen.add(fk)
                    ex.signals.append({"type": "user-enum", "file": h.file, "line": um + 1, "fid": h.idx, "func": h.name, "snippet": one_line(sf.lines[um], 70), "check": one_line(sf.lines[um], 30), "tainted": False})

# ----------------------------------------------------------------------------- driver
def extract(repo):
    ex = Extraction(repo); load_files(ex)
    for sf in ex.files: ex.imports[sf.rel] = extract_imports(sf)
    for sf in ex.files: build_funcs(ex, sf)
    build_hints(ex)
    find_routes(ex); build_edges(ex); taint_fixpoint(ex); annotate_routes(ex)
    for f in ex.funcs: scan_func(ex, f)
    for sf in ex.files: scan_file_level(ex, sf)
    run_login_enum(ex)
    ex.pkgs = parse_packages(repo)
    return ex
