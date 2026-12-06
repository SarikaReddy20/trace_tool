import os, pickle, sqlite3
from flask import Flask, request, redirect

app = Flask(__name__)
app.secret_key = "hunter2-flask-session-key"
DB_PASSWORD = os.environ.get("DB_PASSWORD")
@app.route("/user")
def user():
    conn = sqlite3.connect("app.db")
    cur = conn.cursor()
    cur.execute("SELECT * FROM users WHERE name = '" + request.args.get("name") + "'")
    return str(cur.fetchall())

@app.route("/user/safe")
def user_safe():
    conn = sqlite3.connect("app.db")
    cur = conn.cursor()
    cur.execute("SELECT * FROM users WHERE name = ?", (request.args.get("name"),))
    return str(cur.fetchall())

@app.route("/load", methods=["POST"])
def load():
    obj = pickle.loads(request.data)
    return str(obj)

@app.route("/go")
def go():
    return redirect(request.args.get("next"))

from flask import abort
from flask_login import login_required, current_user

# safe: ownership check through current_user() before touching the record
@app.route("/accounts/<int:aid>", methods=["PUT"])
@login_required
def update_account(aid):
    if current_user().id != aid:
        abort(403)
    cur = sqlite3.connect("app.db").cursor()
    cur.execute("UPDATE accounts SET name = ? WHERE id = ?", (request.form.get("name"), aid))
    return "ok"

# IDOR candidate: any logged-in user can delete any note
@app.route("/notes/<int:nid>", methods=["DELETE"])
@login_required
def delete_note(nid):
    cur = sqlite3.connect("app.db").cursor()
    cur.execute("DELETE FROM notes WHERE id = ?", (nid,))
    return "deleted"

from urllib.parse import urlsplit
from flask import url_for

# safe: the redirect target is checked to stay on this host
@app.route("/after-login")
def after_login():
    nxt = request.args.get("next")
    if not nxt or urlsplit(nxt).netloc != "":
        nxt = url_for("user")
    return redirect(nxt)

# safe: url_for always builds an internal URL
@app.route("/profile")
def profile():
    return redirect(url_for("user", name=request.args.get("name")))

import random

# weak: a password-reset token from the non-cryptographic PRNG
def make_reset_token():
    return str(random.randint(100000, 999999))

# safe: seeded sampling of training rows (the word "tokens" is about text, not secrets)
def sample_rows(rows, max_tokens, seed=7):
    rng = random.Random(seed)
    return rng.sample(rows, min(len(rows), max_tokens))

if __name__ == "__main__":
    app.run(debug=True)
