"""
NovaPay — intentionally vulnerable fintech web app + API.

This is a DELIBERATE pentest practice target. Every vulnerability below is
documented in docs/vulnerabilities.md with its CWE/OWASP mapping. Do not
deploy this anywhere reachable from the internet.

Routes:
  Web portal (session-cookie auth, renders HTML):
    GET  /                      landing page
    GET/POST /register         create account
    GET/POST /login            VULN-01: SQL injection
    GET  /dashboard            requires login
    GET  /account/<id>/statement   VULN-02: IDOR (no ownership check)
    GET/POST /profile          VULN-03: stored XSS in "notes" field
    GET  /admin                VULN-04: broken access control (no role check)
    GET/POST /transfer         VULN-05: no CSRF protection
    GET  /logout

  REST API (JWT bearer auth, returns JSON):
    POST /api/auth/login                        issues a JWT
    GET  /api/accounts/<id>                      VULN-06: BOLA
    GET  /api/accounts/<id>/transactions         VULN-06b: BOLA + excessive data exposure
    PUT  /api/users/<id>                         VULN-07: mass assignment (is_admin)
    GET  /api/users                              VULN-08: missing auth, leaks password hashes
    POST /api/transfer                           VULN-09: no rate limiting (brute-forceable)
"""

import sqlite3
import os
import hashlib
import jwt
import datetime
from flask import Flask, request, session, redirect, url_for, render_template, jsonify, g

app = Flask(__name__)
app.secret_key = "novapay_dev_session_key"  # fine for session cookies; the JWT secret below is the real finding

DB_PATH = os.path.join(os.path.dirname(__file__), "novapay.db")

# VULN-10 (supporting finding): hardcoded, weak JWT signing secret committed to source control.
# A real engagement would flag this as a finding even before cracking it, because it's
# visible to anyone with repo access and never rotates.
JWT_SECRET = "novapay_secret_2023"


# ---------------------------------------------------------------------------
# DB helpers
# ---------------------------------------------------------------------------

def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(DB_PATH)
        g.db.row_factory = sqlite3.Row
    return g.db


@app.teardown_appcontext
def close_db(exception=None):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def weak_hash(password: str) -> str:
    # VULN-11: passwords hashed with unsalted MD5 instead of a proper KDF (bcrypt/argon2/scrypt)
    return hashlib.md5(password.encode()).hexdigest()


def init_db():
    conn = sqlite3.connect(DB_PATH)
    conn.executescript("""
    DROP TABLE IF EXISTS users;
    DROP TABLE IF EXISTS accounts;
    DROP TABLE IF EXISTS transactions;

    CREATE TABLE users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT UNIQUE NOT NULL,
        password_hash TEXT NOT NULL,
        is_admin INTEGER DEFAULT 0,
        notes TEXT DEFAULT ''
    );

    CREATE TABLE accounts (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER NOT NULL,
        balance REAL NOT NULL,
        FOREIGN KEY(user_id) REFERENCES users(id)
    );

    CREATE TABLE transactions (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        account_id INTEGER NOT NULL,
        description TEXT,
        amount REAL,
        FOREIGN KEY(account_id) REFERENCES accounts(id)
    );
    """)

    demo_users = [
        ("alice", "alicepw123", 0),
        ("bob", "bobpw456", 0),
        ("admin", "n0vapay_adm1n!", 1),
    ]
    for username, pw, is_admin in demo_users:
        conn.execute(
            "INSERT INTO users (username, password_hash, is_admin) VALUES (?, ?, ?)",
            (username, weak_hash(pw), is_admin),
        )

    conn.execute("INSERT INTO accounts (user_id, balance) VALUES (1, 4200.50)")
    conn.execute("INSERT INTO accounts (user_id, balance) VALUES (2, 980.00)")
    conn.execute("INSERT INTO accounts (user_id, balance) VALUES (3, 999999.00)")

    conn.execute("INSERT INTO transactions (account_id, description, amount) VALUES (1, 'Coffee Shop', -4.50)")
    conn.execute("INSERT INTO transactions (account_id, description, amount) VALUES (1, 'Salary', 3000.00)")
    conn.execute("INSERT INTO transactions (account_id, description, amount) VALUES (2, 'Rent', -900.00)")

    conn.commit()
    conn.close()


# ---------------------------------------------------------------------------
# Web portal
# ---------------------------------------------------------------------------

@app.route("/")
def index():
    return render_template("index.html")


@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        username = request.form["username"]
        password = request.form["password"]
        db = get_db()
        db.execute(
            "INSERT INTO users (username, password_hash) VALUES (?, ?)",
            (username, weak_hash(password)),
        )
        user_id = db.execute("SELECT id FROM users WHERE username=?", (username,)).fetchone()["id"]
        db.execute("INSERT INTO accounts (user_id, balance) VALUES (?, 0)", (user_id,))
        db.commit()
        return redirect(url_for("login"))
    return render_template("register.html")


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form["username"]
        password = request.form["password"]
        db = get_db()

        # VULN-01: SQL Injection (CWE-89 / OWASP A03:2021-Injection).
        # Query is built with raw string formatting instead of a parameterized
        # query, so e.g. username = "admin' --" bypasses the password check.
        query = f"SELECT * FROM users WHERE username = '{username}' AND password_hash = '{weak_hash(password)}'"
        try:
            user = db.execute(query).fetchone()
        except sqlite3.OperationalError:
            user = None

        if user:
            session["user_id"] = user["id"]
            session["username"] = user["username"]
            session["is_admin"] = bool(user["is_admin"])
            return redirect(url_for("dashboard"))
        return render_template("login.html", error="Invalid credentials")
    return render_template("login.html")


@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("index"))


def require_login():
    return "user_id" in session


@app.route("/dashboard")
def dashboard():
    if not require_login():
        return redirect(url_for("login"))
    db = get_db()
    account = db.execute("SELECT * FROM accounts WHERE user_id=?", (session["user_id"],)).fetchone()
    user = db.execute("SELECT * FROM users WHERE id=?", (session["user_id"],)).fetchone()
    return render_template("dashboard.html", account=account, user=user)


@app.route("/account/<int:account_id>/statement")
def statement(account_id):
    if not require_login():
        return redirect(url_for("login"))
    db = get_db()
    # VULN-02: Insecure Direct Object Reference (CWE-639 / OWASP A01:2021-Broken Access Control).
    # Any logged-in user can view ANY account's statement by changing the ID in the URL —
    # there's no check that account_id actually belongs to session["user_id"].
    account = db.execute("SELECT * FROM accounts WHERE id=?", (account_id,)).fetchone()
    if not account:
        return "Account not found", 404
    txns = db.execute("SELECT * FROM transactions WHERE account_id=?", (account_id,)).fetchall()
    return render_template("statement.html", account=account, txns=txns)


@app.route("/profile", methods=["GET", "POST"])
def profile():
    if not require_login():
        return redirect(url_for("login"))
    db = get_db()
    if request.method == "POST":
        # VULN-03: Stored XSS (CWE-79 / OWASP A03:2021-Injection).
        # "notes" is saved raw and rendered with the `| safe` filter in
        # dashboard.html, so a payload like <script>...</script> executes
        # whenever the attacker's own profile (or an admin viewing it) is loaded.
        notes = request.form["notes"]
        db.execute("UPDATE users SET notes=? WHERE id=?", (notes, session["user_id"]))
        db.commit()
    user = db.execute("SELECT * FROM users WHERE id=?", (session["user_id"],)).fetchone()
    return render_template("profile.html", user=user)


@app.route("/admin")
def admin():
    # VULN-04: Broken Access Control (CWE-862 Missing Authorization / OWASP A01:2021).
    # The admin link is only hidden client-side in the nav bar template —
    # this route itself only checks that *someone* is logged in, not that
    # they're an admin. Any authenticated user can browse straight to /admin.
    if not require_login():
        return redirect(url_for("login"))
    db = get_db()
    users = db.execute("SELECT id, username, is_admin FROM users").fetchall()
    return render_template("admin.html", users=users)


@app.route("/transfer", methods=["GET", "POST"])
def transfer():
    if not require_login():
        return redirect(url_for("login"))
    db = get_db()
    message = None
    if request.method == "POST":
        # VULN-05: No CSRF protection (CWE-352 / OWASP A01:2021).
        # There's no CSRF token on this form, so a malicious page the victim
        # visits while logged in to NovaPay could auto-submit a transfer.
        to_account_id = request.form["to_account_id"]
        amount = float(request.form["amount"])
        from_account = db.execute("SELECT * FROM accounts WHERE user_id=?", (session["user_id"],)).fetchone()
        if from_account and from_account["balance"] >= amount:
            db.execute("UPDATE accounts SET balance = balance - ? WHERE id=?", (amount, from_account["id"]))
            db.execute("UPDATE accounts SET balance = balance + ? WHERE id=?", (amount, to_account_id))
            db.execute(
                "INSERT INTO transactions (account_id, description, amount) VALUES (?, ?, ?)",
                (from_account["id"], f"Transfer to account {to_account_id}", -amount),
            )
            db.commit()
            message = "Transfer complete"
        else:
            message = "Insufficient funds"
    return render_template("transfer.html", message=message)


# ---------------------------------------------------------------------------
# REST API (used by the mobile app in Phase 3)
# ---------------------------------------------------------------------------

@app.route("/api/auth/login", methods=["POST"])
def api_login():
    data = request.get_json(force=True)
    db = get_db()
    user = db.execute(
        "SELECT * FROM users WHERE username=? AND password_hash=?",
        (data.get("username"), weak_hash(data.get("password", ""))),
    ).fetchone()
    if not user:
        return jsonify({"error": "invalid credentials"}), 401

    token = jwt.encode(
        {
            "user_id": user["id"],
            "username": user["username"],
            "is_admin": bool(user["is_admin"]),
            "exp": datetime.datetime.utcnow() + datetime.timedelta(hours=12),
        },
        JWT_SECRET,
        algorithm="HS256",
    )
    return jsonify({"token": token})


def decode_token():
    auth = request.headers.get("Authorization", "")
    if not auth.startswith("Bearer "):
        return None
    try:
        return jwt.decode(auth[7:], JWT_SECRET, algorithms=["HS256"])
    except jwt.PyJWTError:
        return None


@app.route("/api/accounts/<int:account_id>", methods=["GET"])
def api_account(account_id):
    claims = decode_token()
    if not claims:
        return jsonify({"error": "unauthorized"}), 401
    # VULN-06: Broken Object Level Authorization / BOLA (OWASP API Security Top 10, API1:2023).
    # The token is validated, but the handler never checks that account_id
    # belongs to claims["user_id"] — any authenticated user can read any
    # account by ID.
    db = get_db()
    account = db.execute("SELECT * FROM accounts WHERE id=?", (account_id,)).fetchone()
    if not account:
        return jsonify({"error": "not found"}), 404
    return jsonify(dict(account))


@app.route("/api/accounts/<int:account_id>/transactions", methods=["GET"])
def api_transactions(account_id):
    claims = decode_token()
    if not claims:
        return jsonify({"error": "unauthorized"}), 401
    # VULN-06b: same BOLA issue, plus excessive data exposure — real APIs
    # should return a trimmed DTO, not every raw column.
    db = get_db()
    txns = db.execute("SELECT * FROM transactions WHERE account_id=?", (account_id,)).fetchall()
    return jsonify([dict(t) for t in txns])


@app.route("/api/users/<int:user_id>", methods=["PUT"])
def api_update_user(user_id):
    claims = decode_token()
    if not claims:
        return jsonify({"error": "unauthorized"}), 401
    # VULN-07: Mass Assignment (OWASP API Security Top 10, API6:2023 — formerly
    # "Excessive Data Exposure"/"Mass Assignment"). The handler blindly applies
    # every key the client sends, including "is_admin", instead of allow-listing
    # which fields a normal user is permitted to change (e.g. just "notes").
    data = request.get_json(force=True)
    db = get_db()
    fields = ", ".join(f"{k}=?" for k in data.keys())
    values = list(data.values()) + [user_id]
    db.execute(f"UPDATE users SET {fields} WHERE id=?", values)
    db.commit()
    return jsonify({"status": "updated"})


@app.route("/api/users", methods=["GET"])
def api_list_users():
    # VULN-08: Missing Function Level Authorization (OWASP API Security Top 10,
    # API5:2023). This is meant to be an admin-only endpoint, but there is NO
    # auth check at all — and it leaks password hashes, a second finding
    # (Excessive Data Exposure, API3:2023) on top of the missing auth.
    db = get_db()
    users = db.execute("SELECT * FROM users").fetchall()
    return jsonify([dict(u) for u in users])


@app.route("/api/transfer", methods=["POST"])
def api_transfer():
    claims = decode_token()
    if not claims:
        return jsonify({"error": "unauthorized"}), 401
    # VULN-09: No rate limiting (OWASP API Security Top 10, API4:2023 —
    # Unrestricted Resource Consumption). Nothing here throttles repeated
    # calls, so this endpoint (and /api/auth/login above) are brute-forceable.
    data = request.get_json(force=True)
    db = get_db()
    from_account = db.execute("SELECT * FROM accounts WHERE user_id=?", (claims["user_id"],)).fetchone()
    amount = float(data.get("amount", 0))
    to_account_id = data.get("to_account_id")
    if from_account and from_account["balance"] >= amount:
        db.execute("UPDATE accounts SET balance = balance - ? WHERE id=?", (amount, from_account["id"]))
        db.execute("UPDATE accounts SET balance = balance + ? WHERE id=?", (amount, to_account_id))
        db.commit()
        return jsonify({"status": "transferred"})
    return jsonify({"error": "insufficient funds"}), 400


if __name__ == "__main__":
    if not os.path.exists(DB_PATH):
        init_db()
    app.run(host="0.0.0.0", port=5000, debug=True)
