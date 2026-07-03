"""
Secure Login System
--------------------
Single-file Flask web app demonstrating:
  - User registration & login with hashed passwords (bcrypt)
  - Input validation + parameterized SQL queries (SQL injection protection)
  - Session management with logout
  - Optional Two-Factor Authentication (TOTP via pyotp)

Run:
    pip install flask bcrypt pyotp qrcode[pil]
    python secure_login_app.py

Then open http://127.0.0.1:5000
"""

import re
import sqlite3
import os
import io
import base64
from flask import (
    Flask, request, render_template_string, redirect,
    url_for, session, flash, g
)
import bcrypt
import pyotp
import qrcode

# ---------- Config ----------
DB_PATH = "secure_login.db"
app = Flask(__name__)
app.secret_key = os.urandom(32)  # change to a fixed secret in production
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"

USERNAME_RE = re.compile(r"^[A-Za-z0-9_]{3,20}$")
PASSWORD_MIN_LEN = 8


# ---------- Database ----------
def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(DB_PATH)
        g.db.row_factory = sqlite3.Row
    return g.db


@app.teardown_appcontext
def close_db(exc=None):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def init_db():
    conn = sqlite3.connect(DB_PATH)
    conn.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            totp_secret TEXT,
            totp_enabled INTEGER DEFAULT 0
        )
    """)
    conn.commit()
    conn.close()


# ---------- Validation helpers ----------
def validate_username(username):
    if not USERNAME_RE.match(username or ""):
        return "Username must be 3-20 characters: letters, numbers, underscore only."
    return None


def validate_password(password):
    if not password or len(password) < PASSWORD_MIN_LEN:
        return f"Password must be at least {PASSWORD_MIN_LEN} characters."
    if not re.search(r"[A-Z]", password):
        return "Password must contain at least one uppercase letter."
    if not re.search(r"[a-z]", password):
        return "Password must contain at least one lowercase letter."
    if not re.search(r"\d", password):
        return "Password must contain at least one digit."
    return None


# ---------- Auth helpers ----------
def hash_password(password: str) -> str:
    return bcrypt.hashpw(password.encode(), bcrypt.gensalt()).decode()


def check_password(password: str, hashed: str) -> bool:
    try:
        return bcrypt.checkpw(password.encode(), hashed.encode())
    except ValueError:
        return False


def login_required(view):
    from functools import wraps

    @wraps(view)
    def wrapped(*args, **kwargs):
        if "user_id" not in session:
            flash("Please log in first.", "error")
            return redirect(url_for("login"))
        return view(*args, **kwargs)
    return wrapped


# ---------- Routes ----------
@app.route("/")
def index():
    if "user_id" in session:
        return redirect(url_for("dashboard"))
    return redirect(url_for("login"))


@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        err = validate_username(username) or validate_password(password)
        if err:
            flash(err, "error")
            return render_template_string(REGISTER_HTML)

        db = get_db()
        # Parameterized query -> prevents SQL injection
        existing = db.execute(
            "SELECT id FROM users WHERE username = ?", (username,)
        ).fetchone()
        if existing:
            flash("Username already taken.", "error")
            return render_template_string(REGISTER_HTML)

        pw_hash = hash_password(password)
        db.execute(
            "INSERT INTO users (username, password_hash) VALUES (?, ?)",
            (username, pw_hash),
        )
        db.commit()
        flash("Registration successful. Please log in.", "success")
        return redirect(url_for("login"))

    return render_template_string(REGISTER_HTML)


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        db = get_db()
        user = db.execute(
            "SELECT * FROM users WHERE username = ?", (username,)
        ).fetchone()

        # Generic error message avoids leaking which field was wrong
        if not user or not check_password(password, user["password_hash"]):
            flash("Invalid username or password.", "error")
            return render_template_string(LOGIN_HTML)

        if user["totp_enabled"]:
            session["pending_user_id"] = user["id"]
            return redirect(url_for("verify_2fa"))

        session.clear()
        session["user_id"] = user["id"]
        session["username"] = user["username"]
        flash("Logged in successfully.", "success")
        return redirect(url_for("dashboard"))

    return render_template_string(LOGIN_HTML)


@app.route("/verify-2fa", methods=["GET", "POST"])
def verify_2fa():
    pending_id = session.get("pending_user_id")
    if not pending_id:
        return redirect(url_for("login"))

    if request.method == "POST":
        code = request.form.get("code", "").strip()
        db = get_db()
        user = db.execute(
            "SELECT * FROM users WHERE id = ?", (pending_id,)
        ).fetchone()

        totp = pyotp.TOTP(user["totp_secret"])
        if totp.verify(code, valid_window=1):
            session.clear()
            session["user_id"] = user["id"]
            session["username"] = user["username"]
            flash("Logged in successfully.", "success")
            return redirect(url_for("dashboard"))
        flash("Invalid 2FA code.", "error")

    return render_template_string(VERIFY_2FA_HTML)


@app.route("/dashboard")
@login_required
def dashboard():
    db = get_db()
    user = db.execute(
        "SELECT * FROM users WHERE id = ?", (session["user_id"],)
    ).fetchone()
    return render_template_string(DASHBOARD_HTML, user=user)


@app.route("/enable-2fa", methods=["GET", "POST"])
@login_required
def enable_2fa():
    db = get_db()
    user = db.execute(
        "SELECT * FROM users WHERE id = ?", (session["user_id"],)
    ).fetchone()

    if request.method == "POST":
        code = request.form.get("code", "").strip()
        totp = pyotp.TOTP(user["totp_secret"])
        if totp.verify(code, valid_window=1):
            db.execute(
                "UPDATE users SET totp_enabled = 1 WHERE id = ?",
                (user["id"],),
            )
            db.commit()
            flash("Two-Factor Authentication enabled.", "success")
            return redirect(url_for("dashboard"))
        flash("Invalid code, try again.", "error")

    if not user["totp_secret"]:
        secret = pyotp.random_base32()
        db.execute(
            "UPDATE users SET totp_secret = ? WHERE id = ?",
            (secret, user["id"]),
        )
        db.commit()
        user = db.execute(
            "SELECT * FROM users WHERE id = ?", (session["user_id"],)
        ).fetchone()

    uri = pyotp.totp.TOTP(user["totp_secret"]).provisioning_uri(
        name=user["username"], issuer_name="SecureLoginSystem"
    )
    qr_img = qrcode.make(uri)
    buf = io.BytesIO()
    qr_img.save(buf, format="PNG")
    qr_b64 = base64.b64encode(buf.getvalue()).decode()

    return render_template_string(
        ENABLE_2FA_HTML, secret=user["totp_secret"], qr_b64=qr_b64
    )


@app.route("/logout")
def logout():
    session.clear()
    flash("You have been logged out.", "success")
    return redirect(url_for("login"))


# ---------- Templates (kept inline for single-file simplicity) ----------
BASE_STYLE = """
<style>
  body{font-family:system-ui,sans-serif;background:#f4f6f8;display:flex;
       justify-content:center;align-items:center;min-height:100vh;margin:0}
  .card{background:#fff;padding:2rem;border-radius:12px;box-shadow:0 4px 20px rgba(0,0,0,.08);
        width:340px}
  h2{margin-top:0;color:#1a1a2e}
  input{width:100%;padding:.6rem;margin:.4rem 0;border:1px solid #ccc;border-radius:6px;
        box-sizing:border-box}
  button{width:100%;padding:.7rem;background:#2563eb;color:#fff;border:none;border-radius:6px;
         cursor:pointer;margin-top:.6rem;font-weight:600}
  button:hover{background:#1d4ed8}
  .flash{padding:.5rem;border-radius:6px;margin-bottom:.6rem;font-size:.9rem}
  .error{background:#fee2e2;color:#b91c1c}
  .success{background:#dcfce7;color:#15803d}
  a{color:#2563eb;text-decoration:none}
  small{color:#666}
  img{display:block;margin:0 auto}
</style>
"""

FLASHES = """
{% with messages = get_flashed_messages(with_categories=true) %}
  {% for category, msg in messages %}
    <div class="flash {{ category }}">{{ msg }}</div>
  {% endfor %}
{% endwith %}
"""

REGISTER_HTML = f"""
<!doctype html><html><head><title>Register</title>{BASE_STYLE}</head>
<body><div class="card">
<h2>Create Account</h2>
{FLASHES}
<form method="post">
  <input name="username" placeholder="Username (3-20 chars)" required>
  <input name="password" type="password" placeholder="Password" required>
  <small>Min 8 chars, incl. uppercase, lowercase, digit.</small>
  <button type="submit">Register</button>
</form>
<p><small>Already have an account? <a href="{{{{ url_for('login') }}}}">Log in</a></small></p>
</div></body></html>
"""

LOGIN_HTML = f"""
<!doctype html><html><head><title>Login</title>{BASE_STYLE}</head>
<body><div class="card">
<h2>Secure Login</h2>
{FLASHES}
<form method="post">
  <input name="username" placeholder="Username" required>
  <input name="password" type="password" placeholder="Password" required>
  <button type="submit">Log In</button>
</form>
<p><small>No account? <a href="{{{{ url_for('register') }}}}">Register</a></small></p>
</div></body></html>
"""

VERIFY_2FA_HTML = f"""
<!doctype html><html><head><title>Verify 2FA</title>{BASE_STYLE}</head>
<body><div class="card">
<h2>Two-Factor Authentication</h2>
{FLASHES}
<form method="post">
  <input name="code" placeholder="6-digit code" required maxlength="6">
  <button type="submit">Verify</button>
</form>
</div></body></html>
"""

ENABLE_2FA_HTML = f"""
<!doctype html><html><head><title>Enable 2FA</title>{BASE_STYLE}</head>
<body><div class="card">
<h2>Set Up 2FA</h2>
{FLASHES}
<p><small>Scan with Google Authenticator / Authy:</small></p>
<img src="data:image/png;base64,{{{{ qr_b64 }}}}" width="200">
<p><small>Or enter manually: <b>{{{{ secret }}}}</b></small></p>
<form method="post">
  <input name="code" placeholder="6-digit code" required maxlength="6">
  <button type="submit">Confirm & Enable</button>
</form>
<p><a href="{{{{ url_for('dashboard') }}}}">Cancel</a></p>
</div></body></html>
"""

DASHBOARD_HTML = f"""
<!doctype html><html><head><title>Dashboard</title>{BASE_STYLE}</head>
<body><div class="card">
<h2>Welcome, {{{{ user['username'] }}}} 👋</h2>
{FLASHES}
<p><small>2FA status: <b>{{{{ 'Enabled' if user['totp_enabled'] else 'Disabled' }}}}</b></small></p>
{{% if not user['totp_enabled'] %}}
<form method="get" action="{{{{ url_for('enable_2fa') }}}}">
  <button type="submit">Enable 2FA</button>
</form>
{{% endif %}}
<form method="get" action="{{{{ url_for('logout') }}}}">
  <button type="submit" style="background:#dc2626">Logout</button>
</form>
</div></body></html>
"""


if __name__ == "__main__":
    init_db()
    app.run(debug=True)
