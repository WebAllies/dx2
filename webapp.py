#!/usr/bin/env python3
from __future__ import annotations

import base64
import hashlib
import hmac
import html
import json
import os
import secrets
import sqlite3
import time
import urllib.parse
from http import cookies
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from cryptography.fernet import Fernet, InvalidToken

from dx import DxQuotaClient, run_race


APP_NAME = "DX Task Hub"
BASE_URL = os.environ.get("DX_BASE_URL", "https://dx9001.com")
DB_PATH = Path(os.environ.get("DX_WEB_DB", "dx_web.sqlite3"))
SECRET_PATH = Path(os.environ.get("DX_WEB_SECRET_FILE", ".dx_web_secret"))
MAX_CONCURRENCY = int(os.environ.get("DX_MAX_CONCURRENCY", "50"))
SESSION_TTL_SECONDS = 60 * 60 * 12


def load_secret() -> bytes:
    if SECRET_PATH.exists():
        return SECRET_PATH.read_bytes().strip()
    secret = Fernet.generate_key()
    SECRET_PATH.write_bytes(secret)
    try:
        SECRET_PATH.chmod(0o600)
    except OSError:
        pass
    return secret


SECRET = load_secret()
FERNET = Fernet(SECRET)


def db() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db() -> None:
    with db() as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                email TEXT NOT NULL UNIQUE,
                password_hash TEXT NOT NULL,
                created_at INTEGER NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS dx_accounts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL,
                area_code TEXT NOT NULL,
                phone TEXT NOT NULL,
                encrypted_password TEXT NOT NULL,
                created_at INTEGER NOT NULL,
                FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
            )
            """
        )


def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 260_000)
    return f"pbkdf2_sha256${base64.b64encode(salt).decode()}${base64.b64encode(digest).decode()}"


def verify_password(password: str, stored: str) -> bool:
    try:
        scheme, salt_b64, digest_b64 = stored.split("$", 2)
        if scheme != "pbkdf2_sha256":
            return False
        salt = base64.b64decode(salt_b64)
        expected = base64.b64decode(digest_b64)
    except Exception:
        return False
    actual = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 260_000)
    return hmac.compare_digest(actual, expected)


def encrypt_password(password: str) -> str:
    return FERNET.encrypt(password.encode()).decode()


def decrypt_password(token: str) -> str:
    return FERNET.decrypt(token.encode()).decode()


def sign(value: str) -> str:
    digest = hmac.new(SECRET, value.encode(), hashlib.sha256).hexdigest()
    return f"{value}.{digest}"


def unsign(signed: str) -> str | None:
    if "." not in signed:
        return None
    value, digest = signed.rsplit(".", 1)
    expected = hmac.new(SECRET, value.encode(), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(digest, expected):
        return None
    return value


def make_session(user_id: int) -> str:
    expires = int(time.time()) + SESSION_TTL_SECONDS
    nonce = secrets.token_urlsafe(12)
    return sign(f"{user_id}:{expires}:{nonce}")


def parse_session(header: str | None) -> int | None:
    jar = cookies.SimpleCookie(header or "")
    morsel = jar.get("dx_session")
    if not morsel:
        return None
    value = unsign(morsel.value)
    if not value:
        return None
    try:
        user_id_raw, expires_raw, _ = value.split(":", 2)
        if int(expires_raw) < int(time.time()):
            return None
        return int(user_id_raw)
    except ValueError:
        return None


def csrf_token(session_cookie: str | None) -> str:
    value = session_cookie or "anonymous"
    return hmac.new(SECRET, f"csrf:{value}".encode(), hashlib.sha256).hexdigest()


def escape(value: Any) -> str:
    return html.escape(str(value), quote=True)


class App(BaseHTTPRequestHandler):
    server_version = "DXTaskHub/1.0"

    def do_GET(self) -> None:
        if self.path == "/":
            return self.landing()
        if self.path == "/login":
            return self.auth_page("login")
        if self.path == "/register":
            return self.auth_page("register")
        if self.path == "/dashboard":
            return self.dashboard()
        if self.path == "/static/app.css":
            return self.css()
        return self.not_found()

    def do_POST(self) -> None:
        path = urllib.parse.urlparse(self.path).path
        if path == "/register":
            return self.register()
        if path == "/login":
            return self.login()
        if path == "/logout":
            return self.logout()
        if path == "/accounts":
            return self.add_account()
        if path.startswith("/accounts/") and path.endswith("/do-task"):
            account_id = path.removeprefix("/accounts/").removesuffix("/do-task").strip("/")
            return self.do_task(account_id)
        return self.not_found()

    @property
    def user_id(self) -> int | None:
        return parse_session(self.headers.get("Cookie"))

    @property
    def csrf(self) -> str:
        jar = cookies.SimpleCookie(self.headers.get("Cookie") or "")
        session = jar.get("dx_session")
        return csrf_token(session.value if session else None)

    def read_form(self) -> dict[str, str]:
        length = int(self.headers.get("Content-Length", "0") or 0)
        raw = self.rfile.read(length).decode("utf-8", "replace")
        return {k: v[-1] for k, v in urllib.parse.parse_qs(raw).items()}

    def read_json(self) -> dict[str, Any]:
        length = int(self.headers.get("Content-Length", "0") or 0)
        if length <= 0:
            return {}
        return json.loads(self.rfile.read(length).decode("utf-8", "replace"))

    def verify_csrf(self, data: dict[str, Any]) -> bool:
        token = str(data.get("csrf", ""))
        return hmac.compare_digest(token, self.csrf)

    def send_html(self, body: str, status: int = 200, headers: list[tuple[str, str]] | None = None) -> None:
        payload = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(payload)))
        for key, value in headers or []:
            self.send_header(key, value)
        self.end_headers()
        self.wfile.write(payload)

    def send_json(self, data: dict[str, Any], status: int = 200) -> None:
        payload = json.dumps(data).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def redirect(self, location: str, headers: list[tuple[str, str]] | None = None) -> None:
        self.send_response(303)
        self.send_header("Location", location)
        for key, value in headers or []:
            self.send_header(key, value)
        self.end_headers()

    def layout(self, title: str, content: str, authed: bool = False) -> str:
        nav = (
            f"""
            <nav class="nav">
              <a class="brand" href="/">{APP_NAME}</a>
              <div class="nav-actions">
                <a href="/dashboard">Dashboard</a>
                <form method="post" action="/logout">
                  <input type="hidden" name="csrf" value="{self.csrf}">
                  <button class="ghost" type="submit">Logout</button>
                </form>
              </div>
            </nav>
            """
            if authed
            else f"""
            <nav class="nav">
              <a class="brand" href="/">{APP_NAME}</a>
              <div class="nav-actions">
                <a href="/login">Login</a>
                <a class="button small" href="/register">Register</a>
              </div>
            </nav>
            """
        )
        return f"""<!doctype html>
        <html lang="en">
        <head>
          <meta charset="utf-8">
          <meta name="viewport" content="width=device-width, initial-scale=1">
          <title>{escape(title)} · {APP_NAME}</title>
          <link rel="stylesheet" href="/static/app.css">
        </head>
        <body>
          {nav}
          {content}
        </body>
        </html>"""

    def landing(self) -> None:
        content = """
        <main class="hero">
          <section class="hero-copy">
            <p class="eyebrow">DX9001 account operations</p>
            <h1>DX Task Hub</h1>
            <p class="lede">A private dashboard for users to save their DX accounts and run task requests without exposing stored DX passwords on screen.</p>
            <div class="hero-actions">
              <a class="button" href="/register">Create account</a>
              <a class="button secondary" href="/login">Login</a>
            </div>
          </section>
          <section class="hero-panel">
            <div class="stat"><span>Encrypted</span><strong>DX passwords</strong></div>
            <div class="stat"><span>Multiple</span><strong>DX accounts</strong></div>
            <div class="stat"><span>Controlled</span><strong>Concurrency</strong></div>
          </section>
        </main>
        """
        self.send_html(self.layout("Home", content, authed=bool(self.user_id)))

    def auth_page(self, mode: str, error: str = "") -> None:
        label = "Create account" if mode == "register" else "Login"
        alt = '<a href="/login">Already have an account?</a>' if mode == "register" else '<a href="/register">Need an account?</a>'
        content = f"""
        <main class="auth-wrap">
          <section class="auth-card">
            <h1>{label}</h1>
            {'<p class="error">' + escape(error) + '</p>' if error else ''}
            <form method="post" action="/{mode}" class="stack">
              <input type="hidden" name="csrf" value="{self.csrf}">
              <label>Email<input required type="email" name="email" autocomplete="email"></label>
              <label>Password<input required type="password" name="password" autocomplete="current-password" minlength="8"></label>
              <button class="button" type="submit">{label}</button>
            </form>
            <p class="muted">{alt}</p>
          </section>
        </main>
        """
        self.send_html(self.layout(label, content, authed=bool(self.user_id)))

    def dashboard(self, notice: str = "") -> None:
        if not self.user_id:
            return self.redirect("/login")
        with db() as conn:
            accounts = conn.execute(
                "SELECT id, area_code, phone, created_at FROM dx_accounts WHERE user_id = ? ORDER BY id DESC",
                (self.user_id,),
            ).fetchall()
        rows = "".join(
            f"""
            <article class="account" data-account-id="{row['id']}">
              <div>
                <span class="pill">+{escape(row['area_code'])}</span>
                <strong>{escape(row['phone'])}</strong>
                <p class="muted">Password stored encrypted and hidden</p>
              </div>
              <button class="button do-task" data-account-id="{row['id']}" data-phone="{escape(row['phone'])}">Do task</button>
            </article>
            """
            for row in accounts
        )
        if not rows:
            rows = '<p class="empty">No DX accounts yet. Add one to start using the dashboard.</p>'
        content = f"""
        <main class="dashboard">
          <section class="dash-head">
            <div>
              <p class="eyebrow">Dashboard</p>
              <h1>Your DX accounts</h1>
            </div>
          </section>
          {'<p class="notice">' + escape(notice) + '</p>' if notice else ''}
          <section class="grid">
            <form method="post" action="/accounts" class="panel stack">
              <input type="hidden" name="csrf" value="{self.csrf}">
              <h2>Add DX account</h2>
              <label>Area code<input required name="area_code" inputmode="numeric" placeholder="33"></label>
              <label>Phone number<input required name="phone" inputmode="tel"></label>
              <label>DX password<input required type="password" name="dx_password" autocomplete="new-password"></label>
              <button class="button" type="submit">Add account</button>
            </form>
            <section class="panel accounts">
              <h2>Saved accounts</h2>
              {rows}
            </section>
          </section>
        </main>
        <dialog id="taskModal">
          <form method="dialog" class="modal stack">
            <h2>Run task requests</h2>
            <p id="modalAccount" class="muted"></p>
            <label>Concurrency<input id="concurrency" type="number" min="1" max="{MAX_CONCURRENCY}" value="20"></label>
            <input id="csrf" type="hidden" value="{self.csrf}">
            <p id="taskStatus" class="muted"></p>
            <div class="modal-actions">
              <button class="ghost" value="cancel">Cancel</button>
              <button id="runTask" class="button" value="default">Do task</button>
            </div>
          </form>
        </dialog>
        <script>
        const modal = document.querySelector('#taskModal');
        const statusEl = document.querySelector('#taskStatus');
        const accountEl = document.querySelector('#modalAccount');
        const runBtn = document.querySelector('#runTask');
        let selectedAccount = null;
        document.querySelectorAll('.do-task').forEach((button) => {{
          button.addEventListener('click', () => {{
            selectedAccount = button.dataset.accountId;
            accountEl.textContent = `Account: ${{button.dataset.phone}}`;
            statusEl.textContent = '';
            modal.showModal();
          }});
        }});
        runBtn.addEventListener('click', async (event) => {{
          event.preventDefault();
          if (!selectedAccount) return;
          runBtn.disabled = true;
          statusEl.textContent = 'Running task requests...';
          try {{
            const response = await fetch(`/accounts/${{selectedAccount}}/do-task`, {{
              method: 'POST',
              headers: {{'Content-Type': 'application/json'}},
              body: JSON.stringify({{
                concurrency: Number(document.querySelector('#concurrency').value),
                csrf: document.querySelector('#csrf').value
              }})
            }});
            const data = await response.json();
            if (!response.ok) throw new Error(data.error || 'Task failed');
            statusEl.textContent = `Done in ${{data.elapsed_ms}} ms. Accepted responses: ${{data.accepted}}/${{data.total}}.`;
          }} catch (error) {{
            statusEl.textContent = error.message;
          }} finally {{
            runBtn.disabled = false;
          }}
        }});
        </script>
        """
        self.send_html(self.layout("Dashboard", content, authed=True))

    def register(self) -> None:
        form = self.read_form()
        if not self.verify_csrf(form):
            return self.auth_page("register", "Session check failed. Please try again.")
        email = form.get("email", "").strip().lower()
        password = form.get("password", "")
        if len(password) < 8:
            return self.auth_page("register", "Password must be at least 8 characters.")
        try:
            with db() as conn:
                cursor = conn.execute(
                    "INSERT INTO users (email, password_hash, created_at) VALUES (?, ?, ?)",
                    (email, hash_password(password), int(time.time())),
                )
                user_id = int(cursor.lastrowid)
        except sqlite3.IntegrityError:
            return self.auth_page("register", "That email is already registered.")
        session = make_session(user_id)
        self.redirect("/dashboard", [("Set-Cookie", f"dx_session={session}; HttpOnly; SameSite=Lax; Path=/")])

    def login(self) -> None:
        form = self.read_form()
        if not self.verify_csrf(form):
            return self.auth_page("login", "Session check failed. Please try again.")
        email = form.get("email", "").strip().lower()
        password = form.get("password", "")
        with db() as conn:
            user = conn.execute("SELECT id, password_hash FROM users WHERE email = ?", (email,)).fetchone()
        if not user or not verify_password(password, user["password_hash"]):
            return self.auth_page("login", "Invalid email or password.")
        session = make_session(int(user["id"]))
        self.redirect("/dashboard", [("Set-Cookie", f"dx_session={session}; HttpOnly; SameSite=Lax; Path=/")])

    def logout(self) -> None:
        form = self.read_form()
        if not self.verify_csrf(form):
            return self.redirect("/")
        self.redirect("/", [("Set-Cookie", "dx_session=; Max-Age=0; HttpOnly; SameSite=Lax; Path=/")])

    def add_account(self) -> None:
        if not self.user_id:
            return self.redirect("/login")
        form = self.read_form()
        if not self.verify_csrf(form):
            return self.dashboard("Session check failed. Please try again.")
        area_code = form.get("area_code", "").strip().lstrip("+")
        phone = form.get("phone", "").strip()
        dx_password = form.get("dx_password", "")
        if not area_code or not phone or not dx_password:
            return self.dashboard("All DX account fields are required.")
        with db() as conn:
            conn.execute(
                """
                INSERT INTO dx_accounts (user_id, area_code, phone, encrypted_password, created_at)
                VALUES (?, ?, ?, ?, ?)
                """,
                (self.user_id, area_code, phone, encrypt_password(dx_password), int(time.time())),
            )
        self.redirect("/dashboard")

    def do_task(self, account_id: str) -> None:
        if not self.user_id:
            return self.send_json({"error": "Login required"}, 401)
        try:
            data = self.read_json()
        except json.JSONDecodeError:
            return self.send_json({"error": "Invalid JSON"}, 400)
        if not self.verify_csrf(data):
            return self.send_json({"error": "Session check failed"}, 403)
        try:
            concurrency = int(data.get("concurrency", 0))
            account_id_int = int(account_id)
        except (TypeError, ValueError):
            return self.send_json({"error": "Invalid request"}, 400)
        if concurrency < 1 or concurrency > MAX_CONCURRENCY:
            return self.send_json({"error": f"Concurrency must be between 1 and {MAX_CONCURRENCY}"}, 400)
        with db() as conn:
            account = conn.execute(
                """
                SELECT area_code, phone, encrypted_password
                FROM dx_accounts
                WHERE id = ? AND user_id = ?
                """,
                (account_id_int, self.user_id),
            ).fetchone()
        if not account:
            return self.send_json({"error": "DX account not found"}, 404)
        try:
            password = decrypt_password(account["encrypted_password"])
        except InvalidToken:
            return self.send_json({"error": "Stored DX password could not be decrypted"}, 500)

        client = DxQuotaClient(BASE_URL, account["area_code"], account["phone"], password)
        login = client.login()
        if not client.token:
            return self.send_json({"error": f"DX login failed: {login.msg or login.data}"}, 502)
        try:
            results, summary, elapsed_ms = run_race(client, concurrency=concurrency, page_size=max(concurrency, 50))
        except SystemExit as exc:
            return self.send_json({"error": str(exc)}, 400)
        accepted = sum(1 for item in results if item.get("http") == 200 and item.get("code") == 200)
        self.send_json(
            {
                "ok": True,
                "elapsed_ms": elapsed_ms,
                "accepted": accepted,
                "total": len(results),
                "summary": {str(key): value for key, value in summary.items()},
            }
        )

    def css(self) -> None:
        css = CSS.encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/css; charset=utf-8")
        self.send_header("Content-Length", str(len(css)))
        self.end_headers()
        self.wfile.write(css)

    def not_found(self) -> None:
        self.send_html(self.layout("Not found", '<main class="auth-wrap"><p>Page not found.</p></main>'), 404)

    def log_message(self, fmt: str, *args: Any) -> None:
        print(f"{self.address_string()} - {fmt % args}")


CSS = """
:root {
  color-scheme: light;
  --ink: #17212b;
  --muted: #5d6b78;
  --line: #d9e0e7;
  --panel: #ffffff;
  --bg: #f5f7f9;
  --brand: #176b87;
  --brand-dark: #0f5065;
  --accent: #d97706;
}
* { box-sizing: border-box; }
body {
  margin: 0;
  font-family: Inter, ui-sans-serif, system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
  color: var(--ink);
  background: var(--bg);
}
a { color: inherit; text-decoration: none; }
.nav {
  height: 68px;
  display: flex;
  align-items: center;
  justify-content: space-between;
  padding: 0 5vw;
  border-bottom: 1px solid var(--line);
  background: rgba(255,255,255,.92);
  position: sticky;
  top: 0;
  z-index: 2;
}
.brand { font-weight: 800; font-size: 1.05rem; }
.nav-actions { display: flex; align-items: center; gap: 18px; }
.nav-actions form { margin: 0; }
.hero {
  min-height: calc(100vh - 68px);
  display: grid;
  grid-template-columns: minmax(0, 1.05fr) minmax(280px, .7fr);
  gap: 36px;
  padding: 9vh 7vw 7vh;
  align-items: center;
}
.hero-copy h1 {
  font-size: clamp(3rem, 8vw, 6.5rem);
  line-height: .92;
  margin: 0 0 24px;
}
.lede { max-width: 680px; color: var(--muted); font-size: 1.2rem; line-height: 1.65; }
.eyebrow { color: var(--accent); font-size: .8rem; font-weight: 800; letter-spacing: 0; text-transform: uppercase; }
.hero-actions, .modal-actions { display: flex; gap: 12px; flex-wrap: wrap; align-items: center; }
.hero-panel, .panel, .auth-card, dialog {
  background: var(--panel);
  border: 1px solid var(--line);
  box-shadow: 0 18px 60px rgba(23, 33, 43, .08);
}
.hero-panel { padding: 28px; display: grid; gap: 16px; }
.stat {
  border-left: 4px solid var(--brand);
  padding: 16px 18px;
  background: #f8fafb;
}
.stat span, .muted { color: var(--muted); }
.stat strong { display: block; font-size: 1.35rem; margin-top: 4px; }
.button, button {
  border: 0;
  background: var(--brand);
  color: white;
  min-height: 44px;
  padding: 0 18px;
  font-weight: 800;
  cursor: pointer;
  border-radius: 8px;
  display: inline-flex;
  align-items: center;
  justify-content: center;
}
.button:hover, button:hover { background: var(--brand-dark); }
.button.secondary, .ghost {
  background: #eef4f6;
  color: var(--ink);
}
.button.small { min-height: 38px; }
.auth-wrap {
  min-height: calc(100vh - 68px);
  display: grid;
  place-items: center;
  padding: 32px;
}
.auth-card { width: min(440px, 100%); padding: 32px; }
.stack { display: grid; gap: 16px; }
label { display: grid; gap: 7px; font-weight: 700; color: #263442; }
input {
  width: 100%;
  min-height: 44px;
  border: 1px solid var(--line);
  border-radius: 8px;
  padding: 0 12px;
  font: inherit;
  background: white;
}
.dashboard { padding: 42px 5vw 60px; }
.dash-head { display: flex; justify-content: space-between; align-items: end; margin-bottom: 24px; }
.dash-head h1, .auth-card h1 { margin: 0; font-size: 2.2rem; }
.grid { display: grid; grid-template-columns: minmax(280px, 380px) minmax(0, 1fr); gap: 24px; align-items: start; }
.panel { padding: 24px; border-radius: 8px; }
.panel h2 { margin: 0 0 16px; }
.accounts { display: grid; gap: 14px; }
.account {
  display: flex;
  justify-content: space-between;
  align-items: center;
  gap: 16px;
  border: 1px solid var(--line);
  border-radius: 8px;
  padding: 16px;
  background: #fbfcfd;
}
.pill {
  display: inline-flex;
  padding: 4px 8px;
  border-radius: 999px;
  background: #e8f2f5;
  color: var(--brand-dark);
  font-size: .85rem;
  font-weight: 800;
  margin-right: 8px;
}
.notice, .error {
  border: 1px solid #f1c27a;
  background: #fff7ed;
  color: #8a4b0b;
  padding: 12px 14px;
  border-radius: 8px;
}
.empty { color: var(--muted); border: 1px dashed var(--line); padding: 18px; border-radius: 8px; }
dialog { width: min(460px, calc(100vw - 32px)); border-radius: 8px; padding: 0; }
dialog::backdrop { background: rgba(23, 33, 43, .48); }
.modal { padding: 26px; }
.modal h2 { margin: 0; }
@media (max-width: 820px) {
  .hero, .grid { grid-template-columns: 1fr; }
  .hero { padding-top: 48px; align-items: start; }
  .account { align-items: stretch; flex-direction: column; }
  .account .button { width: 100%; }
}
"""


def main() -> None:
    init_db()
    host = os.environ.get("DX_WEB_HOST", "127.0.0.1")
    port = int(os.environ.get("DX_WEB_PORT", "8000"))
    server = ThreadingHTTPServer((host, port), App)
    print(f"{APP_NAME} running at http://{host}:{port}")
    server.serve_forever()


if __name__ == "__main__":
    main()
