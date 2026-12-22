# 🔧 How to Fix the Vulnerable Lab

## 1. Reflected XSS (GET /?name=)

**Problem:** The `name` parameter is reflected into the page unescaped, so an attacker can run JavaScript in a victim's browser.

**Fix:** Escape user input before rendering it in HTML.

```python
from html import escape
name = escape(qs.get("name", ["Guest"])[0])
```

**Defense in depth:** Use a templating engine with auto-escaping (Jinja2), and set a `Content-Security-Policy` header.

---

## 2. SQL Injection (POST /login)

**Problem:** User input is interpolated directly into a SQL query string:
```python
query = f"SELECT * FROM users WHERE username = '{username}' AND password = '{password}'"
```
An attacker can log in as anyone with `' OR '1'='1`.

**Fix:** Use parameterized queries (placeholders), never string interpolation.

```python
cursor.execute(
    "SELECT * FROM users WHERE username = ? AND password = ?",
    (username, password),
)
```

**Additional hardening:** Hash passwords with bcrypt/argon2 — never store or compare plaintext.

---

## 3. IDOR — Insecure Direct Object Reference (GET /user/<id>)

**Problem:** Any user ID is returned with no access-control check, so a user can view another user's profile.

**Fix:** Check that the current user is authorized to view the requested resource.

```python
if not current_user_can_view(uid):
    self._send("<h2>Forbidden</h2>", 403)
    return
```

**Better:** Use indirect references (UUIDs, opaque tokens) and enforce object-level authorization on every request.

---

## Golden rules
1. **Never trust client input** — validate and sanitize everything.
2. **Escape on output** (XSS), **parameterize on query** (SQLi), **authorize on access** (IDOR).
3. **Use frameworks with built-in protections** (Django, Flask, Rails) rather than rolling your own.
