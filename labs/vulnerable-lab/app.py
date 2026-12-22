#!/usr/bin/env python3
"""
INTENTIONALLY VULNERABLE WEB LAB — EDUCATIONAL ONLY
==================================================
A tiny Python web app with deliberate vulnerabilities for learning how to
find and fix them. Runs on localhost only.

Vulnerabilities demonstrated:
  1. Reflected XSS        — GET /?name=<script>alert(1)</script>
  2. SQL Injection        — POST /login  (username=' OR '1'='1)
  3. Insecure Direct Object Reference (IDOR) — GET /user/<id>

NEVER deploy this to a public network or the internet. It has no
authentication, no sanitization, and is intentionally insecure.
"""

from html import escape
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlparse

HOST, PORT = "127.0.0.1", 8080

# Simulated "database" — in reality these would come from a real DB
USERS = {
    1: {"id": 1, "name": "Alice",    "role": "developer"},
    2: {"id": 2, "name": "Bob",      "role": "designer"},
    3: {"id": 3, "name": "Carol",    "role": "security"},
}

LOGIN_TEMPLATE = """<!doctype html>
<html><body style="font-family:sans-serif;padding:2rem">
<h2>Lab Login</h2>
<p class="mono">Try: username = <code>admin' --</code> or <code>' OR '1'='1</code></p>
<form method="post" action="/login">
  <label>Username <input name="username"></label><br><br>
  <label>Password <input name="password" type="password"></label><br><br>
  <button type="submit">Login</button>
</form>
{payload}
</body></html>"""

USER_TEMPLATE = """<!doctype html>
<html><body style="font-family:sans-serif;padding:2rem">
<h2>User Profile</h2>
<p>ID: {id}</p>
<p>Name: {name}</p>
<p>Role: {role}</p>
<p><a href="/">Back</a></p>
</body></html>"""


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass  # quiet console

    def do_GET(self):
        parsed = urlparse(self.path)
        path = parsed.path
        qs = parse_qs(parsed.query)

        if path == "/":
            name = qs.get("name", ["Guest"])[0]
            # VULN: reflected XSS — name is injected unescaped
            body = f"""<!doctype html>
<html><body style="font-family:sans-serif;padding:2rem">
<h1>Welcome, {name}</h1>
<p><a href="/login">Go to login lab</a></p>
</body></html>"""
            self._send(body)
        elif path.startswith("/user/"):
            # VULN: IDOR — any numeric id is returned, no access control
            try:
                uid = int(path.split("/user/")[1])
            except (ValueError, IndexError):
                self._send("<h2>Invalid user ID</h2>", 404)
                return
            u = USERS.get(uid)
            if not u:
                self._send("<h2>User not found</h2>", 404)
                return
            self._send(USER_TEMPLATE.format(**u))
        else:
            self._send("<h2>Not found</h2><p><a href="/">Home</a></p>", 404)

    def do_POST(self):
        if self.path == "/login":
            length = int(self.headers.get("Content-Length", 0))
            body = self.rfile.read(length).decode()
            data = parse_qs(body)
            username = data.get("username", [""])[0]
            password = data.get("password", [""])[0]

            # VULN: SQL injection — string interpolation into a "query"
            # (Here we simulate a vulnerable query against an in-memory dict)
            query = f"SELECT * FROM users WHERE username = '{username}' AND password = '{password}'"
            print(f"\n[VULNERABLE QUERY] {query}\n")

            # Simulate auth bypass: any non-empty username "succeeds" because
            # the injected SQL makes the WHERE clause always true.
            if username.strip():
                msg = f"<p style='color:green'>✅ Logged in as {escape(username)}</p>"
            else:
                msg = "<p style='color:red'>❌ Login failed</p>"

            self._send(LOGIN_TEMPLATE.format(payload=msg))
        else:
            self._send("<h2>Not found</h2>", 404)

    def _send(self, body, code=200):
        b = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)


def main():
    print("=" * 60)
    print("⚠️  INTENTIONALLY VULNERABLE LAB — localhost only")
    print(f"    http://{HOST}:{PORT}")
    print("    XSS:       http://127.0.0.1:8080/?name=<script>alert(1)</script>")
    print("    SQLi:      POST /login  username: ' OR '1'='1")
    print("    IDOR:      http://127.0.0.1:8080/user/1 , /user/2 , /user/3")
    print("    NEVER expose this to a network or the internet.")
    print("=" * 60)
    server = HTTPServer((HOST, PORT), Handler)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down.")
        server.server_close()


if __name__ == "__main__":
    main()
