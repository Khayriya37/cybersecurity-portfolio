# 🔒 Security Headers Report Card

Fetches a domain's HTTP response headers and grades its security-header posture (A–F), with remediation tips for missing headers.

## Headers checked
- Content-Security-Policy (CSP)
- Strict-Transport-Security (HSTS)
- X-Content-Type-Options
- X-Frame-Options
- Referrer-Policy
- Permissions-Policy

## Usage

```bash
python headers_report.py https://example.com
```

## Sample output
```
Security Headers Report Card — https://example.com
-------------------------------------------------------
  ✅ Content-Security-Policy (CSP): default-src 'self'
  ❌ Strict-Transport-Security (HSTS) — missing
  ✅ X-Content-Type-Options: nosniff
  ❌ X-Frame-Options — missing
  ✅ Referrer-Policy: no-referrer
  ❌ Permissions-Policy — missing
-------------------------------------------------------
Grade: C (3/6)

Remediation:
  • Add Strict-Transport-Security to force browsers to use HTTPS only.
  • Add X-Frame-Options: DENY or SAMEORIGIN to prevent clickjacking.
  • Add Permissions-Policy to restrict browser features (camera, geolocation, microphone, etc.).
```

## ⚠️ Authorization
Only scan domains you own or have explicit written permission to test.

## What I learned
- HTTP response headers and their security role
- Making HTTP requests with Python stdlib
- Communicating risk and remediation clearly (A–F grade)
