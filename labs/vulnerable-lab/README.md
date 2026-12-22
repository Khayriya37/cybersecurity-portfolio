# ⚠️ Intentional Vulnerable Web Lab

A deliberately insecure Python web app for learning how common web vulnerabilities work — and how to fix them.

## ⛔ CRITICAL WARNING

**This app is intentionally vulnerable.** It has:
- No authentication
- No input sanitization
- No access control

**Run it only on `127.0.0.1` (localhost). Never expose it to your network or the internet.**

## Vulnerabilities included

| # | Vulnerability | Endpoint | Example |
|---|---------------|----------|---------|
| 1 | Reflected XSS | `/?name=` | `<script>alert(1)</script>` |
| 2 | SQL Injection | `POST /login` | username: `' OR '1'='1` |
| 3 | IDOR | `/user/<id>` | `/user/1`, `/user/2`, `/user/3` |

## Run it

```bash
python app.py
# Visit: http://127.0.0.1:8080
```

## How to fix each flaw

See [`FIXES.md`](FIXES.md).

## What I learned
- How XSS, SQLi, and IDOR work under the hood
- Why input validation, output encoding, parameterized queries, and authorization checks matter
- How to build a vulnerable lab safely for teaching (localhost only)
