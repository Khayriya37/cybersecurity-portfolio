# 🔧 How to fix every vulnerability

## 1 & 2. SQL Injection → Parameterized queries

**Bad:**
```python
query = f"SELECT * FROM users WHERE username = '{username}'"
```

**Good:**
```python
cursor.execute(
    "SELECT * FROM users WHERE username = ? AND password = ?",
    (username, password),
)
```
Use an ORM (SQLAlchemy, Django ORM) or parameterized queries everywhere. Never build SQL with f-strings or `+`.

## 3. Reflected XSS → Escape output

**Bad:** Rendering `{{ search_term }}` raw in HTML.

**Good:** Use Jinja2 auto-escaping (default in Flask templates) or explicitly escape:
```html
<p>Results for: {{ search_term }}</p>
```
Never use `|safe` on untrusted input.

## 4. Stored XSS → Sanitize on input, escape on output

- Validate and strip HTML from reviews using a library like `bleach`.
- Escape all user-generated content when rendering.
- Implement Content-Security-Policy (CSP) headers as defense in depth.

## 5. IDOR → Authorization checks on every request

**Bad:**
```python
order = get_order_by_id(order_id)  # no ownership check
return render_template('order.html', order=order)
```

**Good:**
```python
order = get_order_by_id(order_id)
if order.user_id != current_user.id:
    abort(403)
return render_template('order.html', order=order)
```
Always verify the current user owns the resource they're requesting.

## 6. Command Injection → Avoid shell execution

**Bad:**
```python
os.system(f"ping {host}")
```

**Good:**
- Don't run shell commands with user input at all.
- If unavoidable, use `subprocess.run([args], shell=False)` with strict allow-list validation on `host` (only alphanumeric, dots, hyphens).
- Better: use a Python ping library instead of shelling out.

## 7. Weak Authentication

- Set a strong, random `secret_key` from an environment variable (`os.urandom(24)`).
- Hash passwords with bcrypt or argon2 — never plaintext.
- Add rate limiting (e.g., Flask-Limiter) on login endpoints.
- Set session timeouts and use `session.permanent = False` with `PERMANENT_SESSION_LIFETIME`.
- Require HTTPS in production.

## 8. Security Misconfiguration

- Set `debug=False` in production.
- Use a production WSGI server (Gunicorn, uWSGI) behind Nginx, not Flask's built-in server.
- Configure generic error pages so stack traces aren't leaked to users.
- Set secure headers: `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Strict-Transport-Security`.

## 9. Sensitive Data Exposure — Payments

**Never do this in a real app:**
- Never log or print credit card numbers.
- Never store raw card numbers in your database.
- Never build your own payment form that POSTs card data to your server.

**Do this instead:**
- Use a certified payment provider (Stripe, PayPal, Adyen, etc.).
- Let the provider handle card data via their SDK (Elements, Checkout, etc.). Your server never sees the raw PAN.
- If you must store payment references, store only tokens provided by the processor.
- Comply with PCI DSS if you handle card data.
- Serve all payment pages over HTTPS with TLS 1.2+.
- Audit dependencies for known vulnerabilities (`safety`, `pip-audit`).

## Golden rules
1. **Never trust client input** — validate and sanitize everything.
2. **Escape on output** (XSS), **parameterize on query** (SQLi), **authorize on access** (IDOR).
3. **Use battle-tested libraries and providers** rather than rolling your own crypto, auth, or payments.
