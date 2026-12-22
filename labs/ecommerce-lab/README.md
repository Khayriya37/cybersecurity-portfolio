# 🛒 Intentionally Vulnerable E-Commerce Lab

A deliberately insecure Flask web application for learning how common web vulnerabilities work — and how to fix them.

## ⛔ CRITICAL WARNING

**This app is intentionally vulnerable.** It has:
- No real authentication
- No input sanitization
- No access control
- Debug mode enabled
- Mock payment processing (no real money)

**Run it only on `127.0.0.1` (localhost). Never expose it to your network or the internet. Never process real payments with this code.**

## What's inside

| # | Vulnerability | Where |
|---|---------------|-------|
| 1 | SQL Injection | Login & product search |
| 2 | Reflected XSS | Search results page |
| 3 | Stored XSS | Product reviews |
| 4 | IDOR | View/edit other users' orders |
| 5 | Command Injection | Admin "network tools" page |
| 6 | Weak Authentication | Predictable sessions, no rate limiting |
| 7 | Security Misconfiguration | Debug mode, verbose errors |
| 8 | Sensitive Data Exposure | Card numbers logged/printed on mock checkout |

See [`VULNERABILITIES.md`](VULNERABILITIES.md) for details and [`REMEDIATION.md`](REMEDIATION.md) for how to fix each one.

## Run it

```bash
python app.py
# Visit: http://127.0.0.1:5000
```

## What I learned
- How OWASP Top 10 vulnerabilities appear in real code
- Why parameterized queries, output encoding, and authorization checks matter
- Why real payment processing requires PCI DSS, tokenization, and trusted providers (Stripe/PayPal)
