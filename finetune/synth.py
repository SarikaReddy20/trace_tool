"""
Synthetic Express / Flask apps for training data. Each app is generated from a random spec (resources, routes,
auth style, authorisation checks, security controls, outbound services, injected flaws), written to disk and then
analysed by the real TRACE pipeline, so the training input is exactly what the tool produces on real code.
"""
import os, random, shutil

RES = {  # name -> (columns, kind)
    "users": (["email", "phone", "full_name"], "pii"), "accounts": (["account_number", "balance"], "financial"),
    "payments": (["card_number", "amount"], "financial"), "patients": (["diagnosis", "medical_record"], "health"),
    "orders": (["item", "quantity", "address"], "pii"), "notes": (["title", "body"], "plain"),
    "products": (["name", "price"], "plain"), "settings": (["theme", "language"], "plain"),
    "messages": (["subject", "body"], "plain"), "roles": (["role", "permission"], "plain"),
}
HOSTS = ["api.mailer.example.com", "crm.example.net", "analytics.example.org", "payments.example.io", "sms.example.com", "geo.example.dev"]
SINGULAR = {"users": "user", "accounts": "account", "payments": "payment", "patients": "patient", "orders": "order", "notes": "note",
            "products": "product", "settings": "setting", "messages": "message", "roles": "role"}

def write(path, text):
    with open(path, "w", encoding="utf8") as f: f.write(text)

def spec(rng):
    s = {"lang": rng.choice(["js", "py"]), "auth": rng.choice(["session", "jwt"]),
         "ctl": {k: rng.random() < p for k, p in [("helmet", .4), ("rate", .35), ("csrf", .3), ("log", .5), ("hash", .6), ("valid", .35), ("tls", .3), ("cors", .3)]},
         "cors_open": rng.random() < .5, "multi": rng.random() < .5, "secret": rng.random() < .25,
         "resources": rng.sample(sorted(RES), rng.randint(2, 5)), "routes": [], "special": []}
    for r in s["resources"]:
        for op in ("list", "get", "create", "update", "delete", "search", "export"):
            if rng.random() < {"list": .7, "get": .6, "create": .6, "update": .45, "delete": .35, "search": .3, "export": .2}[op]:
                s["routes"].append({"res": r, "op": op, "auth": rng.random() < .75, "authz": rng.random() < .45,
                                    "sqli": op == "search" and rng.random() < .5, "ext": rng.random() < .12,
                                    "ext_plain": rng.random() < .35, "host": rng.choice(HOSTS), "upd_path": rng.random() < .5})
    for sp, p in [("login", .8), ("signup", .6), ("logout", .5), ("forgot", .35), ("upload", .3), ("transfer", .2), ("role", .2), ("admin", .3),
                  ("profile", .4), ("redirect", .15), ("preview", .12), ("calc", .1), ("ping", .1), ("report", .12), ("import", .1)]:
        if rng.random() < p: s["special"].append({"kind": sp, "auth": rng.random() < .7, "authz": rng.random() < .4})
    return s

# ---------------------------------------------------------------------------------------------- Express
def js_route(rt, s, R):
    r, op = rt["res"], rt["op"]; cols, _ = RES[r]; one = SINGULAR[r]
    mw = ("requireLogin, " if s["auth"] == "session" else "verifyToken, ") if rt["auth"] else ""
    uid = "req.session.userId" if s["auth"] == "session" else "req.user.id"
    adm = "req.session.isAdmin" if s["auth"] == "session" else "req.user.role === 'admin'"
    check = f"  if (String({uid}) !== req.params.id && !({adm})) return res.status(403).end();\n" if rt["authz"] and rt["auth"] else ""
    body = "value" if s["ctl"]["valid"] else "req.body"
    val = f"  const {{ error, value }} = {one}Schema.validate(req.body);\n  if (error) return res.status(400).json({{ error: 'invalid input' }});\n" if s["ctl"]["valid"] and op in ("create", "update") else ""
    ext = ""
    if rt["ext"] and op in ("create", "update"):
        ext = f"  axios.post('{'http' if rt['ext_plain'] else 'https'}://{rt['host']}/v1/events', {{ {cols[0]}: {body}.{cols[0]} }});\n"
    c = ", ".join(cols)
    if op == "list": return f"{R}.get('/{r}', {mw}(req, res) => {{\n  db.query('SELECT id, {c} FROM {r} LIMIT 50', (err, rows) => res.json(rows));\n}});\n"  # template text written into synthetic training apps, never executed here  # nosec B608
    if op == "get": return f"{R}.get('/{r}/:id', {mw}(req, res) => {{\n{check}  db.query('SELECT id, {c} FROM {r} WHERE id = ?', [req.params.id], (err, rows) => res.json(rows[0]));\n}});\n"  # template text written into synthetic training apps, never executed here  # nosec B608
    if op == "create":
        ph = ", ".join("?" for _ in cols); vs = ", ".join(f"{body}.{x}" for x in cols)
        return f"{R}.post('/{r}', {mw}(req, res) => {{\n{val}{ext}  db.query('INSERT INTO {r} ({c}) VALUES ({ph})', [{vs}], (err) => res.status(201).json({{ ok: true }}));\n}});\n"  # template text written into synthetic training apps, never executed here  # nosec B608
    if op == "update":
        sets = ", ".join(f"{x} = ?" for x in cols); vs = ", ".join(f"{body}.{x}" for x in cols)
        if rt["upd_path"]:
            return f"{R}.put('/{r}/:id', {mw}(req, res) => {{\n{check}{val}{ext}  db.query('UPDATE {r} SET {sets} WHERE id = ?', [{vs}, req.params.id], () => res.json({{ ok: true }}));\n}});\n"  # template text written into synthetic training apps, never executed here  # nosec B608
        return f"{R}.post('/{r}/update', {mw}(req, res) => {{\n{val}{ext}  db.query('UPDATE {r} SET {sets} WHERE id = ?', [{vs}, {body}.id], () => res.json({{ ok: true }}));\n}});\n"  # template text written into synthetic training apps, never executed here  # nosec B608
    if op == "delete": return f"{R}.delete('/{r}/:id', {mw}(req, res) => {{\n{check}  db.query('DELETE FROM {r} WHERE id = ?', [req.params.id], () => res.status(204).end());\n}});\n"  # template text written into synthetic training apps, never executed here  # nosec B608
    if op == "search":
        q = f"\"SELECT id, {c} FROM {r} WHERE {cols[0]} LIKE '%\" + req.query.q + \"%'\"" if rt["sqli"] else f"'SELECT id, {c} FROM {r} WHERE {cols[0]} LIKE ?', ['%' + req.query.q + '%']"  # template text written into synthetic training apps, never executed here  # nosec B608
        return f"{R}.get('/{r}/search', {mw}(req, res) => {{\n  db.query({q}, (err, rows) => res.json(rows));\n}});\n"
    if op == "export": return f"{R}.get('/{r}/export', {mw}(req, res) => {{\n  db.query('SELECT * FROM {r}', (err, rows) => res.json(rows));\n}});\n"  # template text written into synthetic training apps, never executed here  # nosec B608

def js_special(sp, s, R):
    k = sp["kind"]; mw = ("requireLogin, " if s["auth"] == "session" else "verifyToken, ") if sp["auth"] else ""
    uid = "req.session.userId" if s["auth"] == "session" else "req.user.id"
    roleck = ("  if (!req.session.isAdmin) return res.status(403).end();\n" if s["auth"] == "session" else "  if (req.user.role !== 'admin') return res.status(403).end();\n") if sp["authz"] else ""
    if k == "login":
        issue = "req.session.userId = rows[0].id; res.json({ ok: true });" if s["auth"] == "session" else "res.json({ token: jwt.sign({ id: rows[0].id, role: rows[0].role }, process.env.JWT_SECRET, { expiresIn: '1h' }) });"
        chk = "await bcrypt.compare(req.body.password, rows[0].password_hash)" if s["ctl"]["hash"] else "rows[0].password === req.body.password"
        return f"{R}.post('/login', async (req, res) => {{\n  db.query('SELECT id, role, password, password_hash FROM users WHERE email = ?', [req.body.email], async (err, rows) => {{\n    if (!rows.length || !({chk})) return res.status(401).json({{ error: 'Invalid credentials' }});\n    {issue}\n  }});\n}});\n"  # template text written into synthetic training apps, never executed here  # nosec B608
    if k == "signup":
        pw = "await bcrypt.hash(req.body.password, 12)" if s["ctl"]["hash"] else "req.body.password"
        return f"{R}.post('/signup', async (req, res) => {{\n  const password = {pw};\n  db.query('INSERT INTO users (email, full_name, password) VALUES (?, ?, ?)', [req.body.email, req.body.full_name, password], () => res.status(201).end());\n}});\n"  # template text written into synthetic training apps, never executed here  # nosec B608
    if k == "logout": return f"{R}.get('/logout', (req, res) => {{\n  req.session && req.session.destroy(() => res.redirect('/'));\n}});\n" if s["auth"] == "session" else f"{R}.post('/logout', verifyToken, (req, res) => {{\n  revoked.add(req.headers.authorization);\n  res.end();\n}});\n"
    if k == "forgot": return f"{R}.post('/forgot-password', (req, res) => {{\n  db.query('SELECT id FROM users WHERE email = ?', [req.body.email], () => res.json({{ sent: true }}));\n}});\n{R}.post('/reset-password', (req, res) => {{\n  db.query('UPDATE users SET password = ? WHERE reset_token = ?', [req.body.password, req.body.token], () => res.json({{ ok: true }}));\n}});\n"  # template text written into synthetic training apps, never executed here  # nosec B608
    if k == "upload": return f"{R}.post('/upload', {mw}upload.single('file'), (req, res) => {{\n  res.json({{ name: req.file.originalname, size: req.file.size }});\n}});\n"
    if k == "transfer": return f"{R}.post('/transfer', {mw}(req, res) => {{\n{roleck}  db.query('UPDATE accounts SET balance = balance - ? WHERE id = ?', [req.body.amount, req.body.from_account], () => res.json({{ ok: true }}));\n}});\n"  # template text written into synthetic training apps, never executed here  # nosec B608
    if k == "role": return f"{R}.post('/users/role', {mw}(req, res) => {{\n{roleck}  db.query('UPDATE users SET role = ? WHERE id = ?', [req.body.role, req.body.user_id], () => res.json({{ ok: true }}));\n}});\n"  # template text written into synthetic training apps, never executed here  # nosec B608
    if k == "admin": return f"{R}.get('/admin/stats', {mw}(req, res) => {{\n{roleck}  db.query('SELECT COUNT(*) AS n FROM users', (err, rows) => res.json(rows[0]));\n}});\n"  # template text written into synthetic training apps, never executed here  # nosec B608
    if k == "profile": return f"{R}.get('/profile', {mw}(req, res) => {{\n  db.query('SELECT email, phone, full_name FROM users WHERE id = ?', [{uid if sp['auth'] else 'req.query.user'}], (err, rows) => res.json(rows[0]));\n}});\n"  # template text written into synthetic training apps, never executed here  # nosec B608
    if k == "redirect": return f"{R}.get('/go', (req, res) => {{\n  res.redirect(req.query.next);\n}});\n"
    if k == "preview": return f"{R}.get('/preview', {mw}(req, res) => {{\n  axios.get(req.query.url).then(r => res.json({{ title: r.data.title }}));\n}});\n"
    if k == "calc": return f"{R}.post('/calc', {mw}(req, res) => {{\n  res.json({{ result: eval(req.body.expr) }});\n}});\n"
    if k == "ping": return f"{R}.post('/ping', {mw}(req, res) => {{\n  exec('ping -c 1 ' + req.body.host, (e, out) => res.json({{ out }}));\n}});\n"
    if k == "report": return f"{R}.get('/report', {mw}(req, res) => {{\n  res.sendFile(req.query.file, {{ root: __dirname }});\n}});\n"
    if k == "import": return f"{R}.post('/import', {mw}(req, res) => {{\n  const obj = serialize.unserialize(req.body.data);\n  res.json({{ ok: !!obj }});\n}});\n"
    return ""

def gen_js(s, root, rng):
    c = s["ctl"]; head = ["const express = require('express');", "const axios = require('axios');"]
    use = ["app.use(express.json());"]
    if c["helmet"]: head.append("const helmet = require('helmet');"); use.append("app.use(helmet());")
    if c["rate"]: head.append("const rateLimit = require('express-rate-limit');"); use.append("app.use(rateLimit({ windowMs: 60000, max: 100 }));")
    if c["log"]: head.append("const morgan = require('morgan');"); use.append("app.use(morgan('combined'));")
    if c["cors"]: head.append("const cors = require('cors');"); use.append("app.use(cors());" if s["cors_open"] else "app.use(cors({ origin: ['https://app.example.com'] }));")
    if s["auth"] == "session":
        head.append("const session = require('express-session');")
        use.append("app.use(session({ secret: process.env.SESSION_SECRET, resave: false, saveUninitialized: false, cookie: { secure: true, httpOnly: true } }));")
    if c["csrf"]: head.append("const csrf = require('csurf');"); use.append("app.use(csrf());")
    lib = []
    if c["hash"]: lib.append("const bcrypt = require('bcrypt');")
    if s["auth"] == "jwt": lib.append("const jwt = require('jsonwebtoken');")
    if c["valid"]: lib.append("const Joi = require('joi');")
    kinds = {sp["kind"] for sp in s["special"]}
    if "upload" in kinds: lib.append("const multer = require('multer');\nconst upload = multer({ dest: 'uploads/' });")
    if "ping" in kinds: lib.append("const { exec } = require('child_process');")
    if "import" in kinds: lib.append("const serialize = require('node-serialize');")
    if s["auth"] == "jwt": lib.append("const revoked = new Set();")
    if s["secret"]: lib.append(f"const API_KEY = \"sk_live_{rng.randrange(16**12):012x}\";")
    auth = ("function requireLogin(req, res, next) {\n  if (!req.session || !req.session.userId) return res.status(401).end();\n  next();\n}\n" if s["auth"] == "session" else
            "function verifyToken(req, res, next) {\n  try {\n    req.user = jwt.verify(req.headers.authorization, process.env.JWT_SECRET);\n    next();\n  } catch (e) {\n    res.status(401).end();\n  }\n}\n")
    schemas = "".join(f"const {SINGULAR[r]}Schema = Joi.object({{ {', '.join(f'{x}: Joi.string().max(200)' for x in RES[r][0])}, id: Joi.number() }});\n" for r in s["resources"]) if c["valid"] else ""
    db = "const mysql = require('mysql');\nconst db = mysql.createConnection({ host: process.env.DB_HOST, user: process.env.DB_USER, password: process.env.DB_PASS, database: 'app' });\nmodule.exports = db;\n"
    listen = "const fs = require('fs');\nconst https = require('https');\nhttps.createServer({ key: fs.readFileSync('key.pem'), cert: fs.readFileSync('cert.pem') }, app).listen(443);\n" if c["tls"] else "app.listen(3000);\n"
    os.makedirs(root, exist_ok=True)
    if not s["multi"]:
        body = "".join(js_route(rt, s, "app") for rt in s["routes"]) + "".join(js_special(sp, s, "app") for sp in s["special"])
        src = "\n".join(head + ["const mysql = require('mysql');"] + lib) + "\nconst app = express();\n" + "\n".join(use) + "\n" + db.split("module.exports")[0].split("\n", 1)[1] + "\n" + auth + schemas + "\n" + body + "\n" + listen
        write(os.path.join(root, "app.js"), src)
    else:
        os.makedirs(os.path.join(root, "routes"), exist_ok=True)
        write(os.path.join(root, "db.js"), db)
        write(os.path.join(root, "auth.js"), ("const jwt = require('jsonwebtoken');\n" if s["auth"] == "jwt" else "") + auth + f"module.exports = {{ {'requireLogin' if s['auth'] == 'session' else 'verifyToken'} }};\n")
        mods = []
        for r in s["resources"]:
            rts = [rt for rt in s["routes"] if rt["res"] == r]
            if not rts: continue
            imp = ["const express = require('express');", "const axios = require('axios');", "const db = require('../db');",
                   f"const {{ {'requireLogin' if s['auth'] == 'session' else 'verifyToken'} }} = require('../auth');"] + (["const Joi = require('joi');"] if c["valid"] else [])
            sch = f"const {SINGULAR[r]}Schema = Joi.object({{ {', '.join(f'{x}: Joi.string().max(200)' for x in RES[r][0])}, id: Joi.number() }});\n" if c["valid"] else ""
            write(os.path.join(root, "routes", f"{r}.js"), "\n".join(imp) + "\nconst router = express.Router();\n" + sch + "".join(js_route(rt, s, "router") for rt in rts) + "module.exports = router;\n")
            mods.append(r)
        sp_lib = [l for l in lib if "Schema" not in l]
        body = "".join(js_special(sp, s, "app") for sp in s["special"])
        src = "\n".join(head + sp_lib + ["const db = require('./db');", f"const {{ {'requireLogin' if s['auth'] == 'session' else 'verifyToken'} }} = require('./auth');"]) + "\nconst app = express();\n" + "\n".join(use) + "\n" + "".join(f"app.use('/api', require('./routes/{m}'));\n" for m in mods) + "\n" + body + "\n" + listen
        write(os.path.join(root, "app.js"), src)
    deps = {"express": "^4.18.2", "mysql": "^2.18.1", "axios": rng.choice(["^1.6.0", "^0.21.1", "^1.7.4"])}
    for k, v in [("helmet", "^7.1.0"), ("express-rate-limit", "^7.1.0"), ("morgan", "^1.10.0"), ("cors", "^2.8.5"), ("csurf", "^1.11.0"), ("bcrypt", "^5.1.1"), ("joi", "^17.11.0")]:
        if {"helmet": c["helmet"], "express-rate-limit": c["rate"], "morgan": c["log"], "cors": c["cors"], "csurf": c["csrf"], "bcrypt": c["hash"], "joi": c["valid"]}[k]: deps[k] = v
    if s["auth"] == "session": deps["express-session"] = "^1.17.3"
    else: deps["jsonwebtoken"] = rng.choice(["^9.0.2", "^8.5.1"])
    if "import" in kinds: deps["node-serialize"] = "0.0.4"
    if "upload" in kinds: deps["multer"] = "^1.4.5-lts.1"
    write(os.path.join(root, "package.json"), '{\n  "name": "app",\n  "dependencies": {\n' + ",\n".join(f'    "{k}": "{v}"' for k, v in deps.items()) + "\n  }\n}\n")

# ---------------------------------------------------------------------------------------------- Flask
def py_route(rt, s, B):
    r, op = rt["res"], rt["op"]; cols, _ = RES[r]; one = SINGULAR[r]
    deco = ("@login_required\n" if s["auth"] == "session" else "@jwt_required()\n") if rt["auth"] else ""
    me = "current_user.id" if s["auth"] == "session" else "get_jwt_identity()"
    adm = "current_user.is_admin" if s["auth"] == "session" else "get_jwt().get(\"role\") == \"admin\""
    check = f"    if {me} != item_id and not {adm}:\n        abort(403)\n" if rt["authz"] and rt["auth"] else ""
    data = f"{one}_schema.load(request.get_json())" if s["ctl"]["valid"] else "request.get_json()"
    ext = f"    requests.post(\"{'http' if rt['ext_plain'] else 'https'}://{rt['host']}/v1/events\", json={{\"{cols[0]}\": data[\"{cols[0]}\"]}})\n" if rt["ext"] and op in ("create", "update") else ""
    c = ", ".join(cols); fn = f"{op}_{r}"
    if op == "list": return f"@{B}.route(\"/{r}\")\n{deco}def {fn}():\n    cur = get_db().cursor()\n    cur.execute(\"SELECT id, {c} FROM {r} LIMIT 50\")\n    return jsonify(cur.fetchall())\n\n"  # template text written into synthetic training apps, never executed here  # nosec B608
    if op == "get": return f"@{B}.route(\"/{r}/<int:item_id>\")\n{deco}def {fn}(item_id):\n{check}    cur = get_db().cursor()\n    cur.execute(\"SELECT id, {c} FROM {r} WHERE id = ?\", (item_id,))\n    return jsonify(cur.fetchone())\n\n"  # template text written into synthetic training apps, never executed here  # nosec B608
    if op == "create":
        return f"@{B}.route(\"/{r}\", methods=[\"POST\"])\n{deco}def {fn}():\n    data = {data}\n{ext}    cur = get_db().cursor()\n    cur.execute(\"INSERT INTO {r} ({c}) VALUES ({', '.join('?' for _ in cols)})\", ({', '.join(f'data[{x!r}]' for x in cols)},))\n    return jsonify(ok=True), 201\n\n"  # template text written into synthetic training apps, never executed here  # nosec B608
    if op == "update":
        sets = ", ".join(f"{x} = ?" for x in cols)
        if rt["upd_path"]:
            return f"@{B}.route(\"/{r}/<int:item_id>\", methods=[\"PUT\"])\n{deco}def {fn}(item_id):\n{check}    data = {data}\n{ext}    cur = get_db().cursor()\n    cur.execute(\"UPDATE {r} SET {sets} WHERE id = ?\", ({', '.join(f'data[{x!r}]' for x in cols)}, item_id))\n    return jsonify(ok=True)\n\n"  # template text written into synthetic training apps, never executed here  # nosec B608
        return f"@{B}.route(\"/{r}/update\", methods=[\"POST\"])\n{deco}def {fn}():\n    data = {data}\n{ext}    cur = get_db().cursor()\n    cur.execute(\"UPDATE {r} SET {sets} WHERE id = ?\", ({', '.join(f'data[{x!r}]' for x in cols)}, data[\"id\"]))\n    return jsonify(ok=True)\n\n"  # template text written into synthetic training apps, never executed here  # nosec B608
    if op == "delete": return f"@{B}.route(\"/{r}/<int:item_id>\", methods=[\"DELETE\"])\n{deco}def {fn}(item_id):\n{check}    cur = get_db().cursor()\n    cur.execute(\"DELETE FROM {r} WHERE id = ?\", (item_id,))\n    return \"\", 204\n\n"  # template text written into synthetic training apps, never executed here  # nosec B608
    if op == "search":
        q = f"\"SELECT id, {c} FROM {r} WHERE {cols[0]} LIKE '%\" + request.args.get(\"q\") + \"%'\"" if rt["sqli"] else f"\"SELECT id, {c} FROM {r} WHERE {cols[0]} LIKE ?\", (\"%\" + request.args.get(\"q\", \"\") + \"%\",)"  # template text written into synthetic training apps, never executed here  # nosec B608
        return f"@{B}.route(\"/{r}/search\")\n{deco}def {fn}():\n    cur = get_db().cursor()\n    cur.execute({q})\n    return jsonify(cur.fetchall())\n\n"
    if op == "export": return f"@{B}.route(\"/{r}/export\")\n{deco}def {fn}():\n    cur = get_db().cursor()\n    cur.execute(\"SELECT * FROM {r}\")\n    return jsonify(cur.fetchall())\n\n"  # template text written into synthetic training apps, never executed here  # nosec B608

def py_special(sp, s, B):
    k = sp["kind"]; deco = ("@login_required\n" if s["auth"] == "session" else "@jwt_required()\n") if sp["auth"] else ""
    roleck = ("    if not current_user.is_admin:\n        abort(403)\n" if s["auth"] == "session" else "    if get_jwt().get(\"role\") != \"admin\":\n        abort(403)\n") if sp["authz"] else ""
    if k == "login":
        ok = "check_password_hash(row[1], data[\"password\"])" if s["ctl"]["hash"] else "row[1] == data[\"password\"]"
        issue = "login_user(User(row[0]))\n    return jsonify(ok=True)" if s["auth"] == "session" else "return jsonify(token=create_access_token(identity=row[0]))"
        return f"@{B}.route(\"/login\", methods=[\"POST\"])\ndef login():\n    data = request.get_json()\n    cur = get_db().cursor()\n    cur.execute(\"SELECT id, password FROM users WHERE email = ?\", (data[\"email\"],))\n    row = cur.fetchone()\n    if not row or not {ok}:\n        return jsonify(error=\"Invalid credentials\"), 401\n    {issue}\n\n"  # template text written into synthetic training apps, never executed here  # nosec B608
    if k == "signup":
        pw = "generate_password_hash(data[\"password\"])" if s["ctl"]["hash"] else "data[\"password\"]"
        return f"@{B}.route(\"/signup\", methods=[\"POST\"])\ndef signup():\n    data = request.get_json()\n    cur = get_db().cursor()\n    cur.execute(\"INSERT INTO users (email, full_name, password) VALUES (?, ?, ?)\", (data[\"email\"], data[\"full_name\"], {pw}))\n    return \"\", 201\n\n"  # template text written into synthetic training apps, never executed here  # nosec B608
    if k == "logout": return f"@{B}.route(\"/logout\")\n@login_required\ndef logout():\n    logout_user()\n    return redirect(\"/\")\n\n" if s["auth"] == "session" else f"@{B}.route(\"/logout\", methods=[\"POST\"])\n@jwt_required()\ndef logout():\n    REVOKED.add(get_jwt()[\"jti\"])\n    return \"\", 204\n\n"
    if k == "forgot": return f"@{B}.route(\"/forgot-password\", methods=[\"POST\"])\ndef forgot_password():\n    cur = get_db().cursor()\n    cur.execute(\"SELECT id FROM users WHERE email = ?\", (request.get_json()[\"email\"],))\n    return jsonify(sent=True)\n\n@{B}.route(\"/reset-password\", methods=[\"POST\"])\ndef reset_password():\n    data = request.get_json()\n    cur = get_db().cursor()\n    cur.execute(\"UPDATE users SET password = ? WHERE reset_token = ?\", (data[\"password\"], data[\"token\"]))\n    return jsonify(ok=True)\n\n"  # template text written into synthetic training apps, never executed here  # nosec B608
    if k == "upload": return f"@{B}.route(\"/upload\", methods=[\"POST\"])\n{deco}def upload():\n    f = request.files[\"file\"]\n    f.save(os.path.join(\"uploads\", secure_filename(f.filename)))\n    return jsonify(ok=True)\n\n"
    if k == "transfer": return f"@{B}.route(\"/transfer\", methods=[\"POST\"])\n{deco}def transfer():\n{roleck}    data = request.get_json()\n    cur = get_db().cursor()\n    cur.execute(\"UPDATE accounts SET balance = balance - ? WHERE id = ?\", (data[\"amount\"], data[\"from_account\"]))\n    return jsonify(ok=True)\n\n"  # template text written into synthetic training apps, never executed here  # nosec B608
    if k == "role": return f"@{B}.route(\"/users/role\", methods=[\"POST\"])\n{deco}def set_role():\n{roleck}    data = request.get_json()\n    cur = get_db().cursor()\n    cur.execute(\"UPDATE users SET role = ? WHERE id = ?\", (data[\"role\"], data[\"user_id\"]))\n    return jsonify(ok=True)\n\n"  # template text written into synthetic training apps, never executed here  # nosec B608
    if k == "admin": return f"@{B}.route(\"/admin/stats\")\n{deco}def admin_stats():\n{roleck}    cur = get_db().cursor()\n    cur.execute(\"SELECT COUNT(*) FROM users\")\n    return jsonify(cur.fetchone())\n\n"  # template text written into synthetic training apps, never executed here  # nosec B608
    if k == "profile":
        who = ("current_user.id" if s["auth"] == "session" else "get_jwt_identity()") if sp["auth"] else "request.args.get(\"user\")"
        return f"@{B}.route(\"/profile\")\n{deco}def profile():\n    cur = get_db().cursor()\n    cur.execute(\"SELECT email, phone, full_name FROM users WHERE id = ?\", ({who},))\n    return jsonify(cur.fetchone())\n\n"  # template text written into synthetic training apps, never executed here  # nosec B608
    if k == "redirect": return f"@{B}.route(\"/go\")\ndef go():\n    return redirect(request.args.get(\"next\"))\n\n"
    if k == "preview": return f"@{B}.route(\"/preview\")\n{deco}def preview():\n    r = requests.get(request.args.get(\"url\"))\n    return jsonify(status=r.status_code)\n\n"
    if k == "calc": return f"@{B}.route(\"/calc\", methods=[\"POST\"])\n{deco}def calc():\n    return jsonify(result=eval(request.form[\"expr\"]))\n\n"
    if k == "ping": return f"@{B}.route(\"/ping\", methods=[\"POST\"])\n{deco}def ping():\n    os.system(\"ping -c 1 \" + request.form[\"host\"])\n    return jsonify(ok=True)\n\n"
    if k == "report": return f"@{B}.route(\"/report\")\n{deco}def report():\n    with open(request.args.get(\"file\")) as fh:\n        return fh.read()\n\n"
    if k == "import": return f"@{B}.route(\"/import\", methods=[\"POST\"])\n{deco}def import_data():\n    obj = pickle.loads(request.data)\n    return jsonify(ok=bool(obj))\n\n"
    return ""

def gen_py(s, root, rng):
    c = s["ctl"]; kinds = {sp["kind"] for sp in s["special"]}
    imp = ["import os, sqlite3", "import requests", "from flask import Flask, request, jsonify, redirect, abort"]
    if s["auth"] == "session": imp.append("from flask_login import LoginManager, login_required, login_user, logout_user, current_user, UserMixin")
    else: imp.append("from flask_jwt_extended import JWTManager, jwt_required, create_access_token, get_jwt_identity, get_jwt")
    if c["hash"]: imp.append("from werkzeug.security import generate_password_hash, check_password_hash")
    if "upload" in kinds: imp.append("from werkzeug.utils import secure_filename")
    if "import" in kinds: imp.append("import pickle")
    if c["rate"]: imp.append("from flask_limiter import Limiter\nfrom flask_limiter.util import get_remote_address")
    if c["csrf"]: imp.append("from flask_wtf.csrf import CSRFProtect")
    if c["log"]: imp.append("import logging")
    if c["cors"]: imp.append("from flask_cors import CORS")
    if c["valid"]: imp.append("from marshmallow import Schema, fields")
    setup = ["app = Flask(__name__)", "app.config[\"SECRET_KEY\"] = os.environ.get(\"SECRET_KEY\")"]
    if s["auth"] == "session": setup += ["login_manager = LoginManager(app)", "", "class User(UserMixin):", "    def __init__(self, uid):", "        self.id = uid", "", "@login_manager.user_loader", "def load_user(uid):", "    return User(uid)"]
    else: setup += ["app.config[\"JWT_SECRET_KEY\"] = os.environ.get(\"JWT_SECRET_KEY\")", "jwt = JWTManager(app)", "REVOKED = set()"]
    if c["rate"]: setup.append("limiter = Limiter(get_remote_address, app=app, default_limits=[\"100 per minute\"])")
    if c["csrf"]: setup.append("CSRFProtect(app)")
    if c["log"]: setup.append("logging.basicConfig(level=logging.INFO)")
    if c["cors"]: setup.append("CORS(app)" if s["cors_open"] else "CORS(app, origins=[\"https://app.example.com\"])")
    if s["secret"]: setup.append(f"API_KEY = \"sk_live_{rng.randrange(16**12):012x}\"")
    if c["helmet"]: setup += ["", "@app.after_request", "def security_headers(resp):", "    resp.headers[\"Content-Security-Policy\"] = \"default-src 'self'\"", "    resp.headers[\"X-Frame-Options\"] = \"DENY\"", "    return resp"]
    schemas = "".join(f"class {SINGULAR[r].title()}Schema(Schema):\n" + "".join(f"    {x} = fields.Str(required=True)\n" for x in RES[r][0]) + "    id = fields.Int()\n\n" + f"{SINGULAR[r]}_schema = {SINGULAR[r].title()}Schema()\n\n" for r in s["resources"]) if c["valid"] else ""
    getdb = "def get_db():\n    return sqlite3.connect(\"app.db\")\n\n"
    run = "if __name__ == \"__main__\":\n    app.run(" + ("ssl_context=(\"cert.pem\", \"key.pem\")" if c["tls"] else "host=\"0.0.0.0\", port=5000") + ")\n"
    os.makedirs(root, exist_ok=True)
    if not s["multi"]:
        body = "".join(py_route(rt, s, "app") for rt in s["routes"]) + "".join(py_special(sp, s, "app") for sp in s["special"])
        write(os.path.join(root, "app.py"), "\n".join(imp) + "\n\n" + "\n".join(setup) + "\n\n" + getdb + schemas + body + run)
    else:
        os.makedirs(os.path.join(root, "views"), exist_ok=True)
        bps = []
        for r in s["resources"]:
            rts = [rt for rt in s["routes"] if rt["res"] == r]
            if not rts: continue
            vimp = [l for l in imp if not l.startswith(("from flask_limiter", "from flask_wtf", "import logging", "from flask_cors"))]
            vimp = [l.replace("from flask import Flask, ", "from flask import Blueprint, ") for l in vimp]
            write(os.path.join(root, "views", f"{r}.py"), "\n".join(vimp) + f"\n\nbp = Blueprint(\"{r}\", __name__)\n\n" + getdb + schemas + "".join(py_route(rt, s, "bp") for rt in rts))
            bps.append(r)
        body = "".join(py_special(sp, s, "app") for sp in s["special"])
        reg = "".join(f"from views.{r} import bp as {r}_bp\napp.register_blueprint({r}_bp, url_prefix=\"/api\")\n" for r in bps)
        write(os.path.join(root, "app.py"), "\n".join(imp) + "\n\n" + "\n".join(setup) + "\n\n" + reg + "\n" + getdb + body + run)
    reqs = ["flask==" + rng.choice(["2.0.1", "2.3.3", "3.0.0", "1.1.2"]), "requests==" + rng.choice(["2.25.1", "2.31.0", "2.32.3"])]
    reqs.append("flask-login==0.6.3" if s["auth"] == "session" else "flask-jwt-extended==4.6.0")
    for k, v in [("rate", "flask-limiter==3.5.0"), ("csrf", "flask-wtf==1.2.1"), ("cors", "flask-cors==" + rng.choice(["3.0.8", "4.0.1"])), ("valid", "marshmallow==3.20.1")]:
        if c[k]: reqs.append(v)
    if "import" in kinds or rng.random() < .2: reqs.append("pyyaml==" + rng.choice(["5.3", "6.0.1"]))
    write(os.path.join(root, "requirements.txt"), "\n".join(reqs) + "\n")

def generate(root, seed):
    rng = random.Random(seed); s = spec(rng)  # reproducible synthetic apps, not security  # nosec B311
    if os.path.isdir(root): shutil.rmtree(root)
    (gen_js if s["lang"] == "js" else gen_py)(s, root, rng)
    return s
