# 🕳️ Vulnerabilities in this lab

Every flaw below is intentional. They map to the OWASP Top 10.

## 1. SQL Injection — Login (`/login`)
User input is interpolated directly into a SQL query:
```sql
SELECT * FROM users WHERE username = '<input>' AND password = '<input>'
```
An attacker can log in as anyone with `' OR '1'='1 --` or dump the database.

## 2. SQL Injection — Product Search (`/search?q=`)
Product names are searched by concatenating user input into SQL, allowing UNION-based data extraction.

## 3. Reflected XSS — Search (`/search?q=<script>alert(1)</script>`)
The search term is echoed back into the HTML without escaping, executing JavaScript in the victim's browser.

## 4. Stored XSS — Product Reviews (`/product/<id>/review`)
User-submitted reviews are stored and displayed to everyone without sanitization. A malicious review steals cookies from anyone who views the product.

## 5. IDOR — Orders (`/order/<id>`)
Any user can view any order by guessing or changing the ID in the URL. No check confirms the order belongs to the logged-in user.

## 6. Command Injection — Admin Tools (`/admin/ping`)
The app passes user input directly to a system shell (`ping <input>`). An attacker can run `; cat /etc/passwd` or `&& dir`.

## 7. Weak Authentication
- `secret_key` is hardcoded and predictable
- No password hashing (passwords stored in plaintext)
- No rate limiting on login (brute-force possible)
- Sessions never expire

## 8. Security Misconfiguration
- `debug=True` in production-style code (leaks source code via error pages)
- Verbose error messages reveal stack traces and file paths

## 9. Sensitive Data Exposure — Mock Checkout (`/checkout`)
The mock payment form "submits" card numbers, which are printed to the server console and stored in a temporary file — simulating how real apps accidentally log payment data.

**Important:** This is a fake payment page. It does not process real transactions. Real payment processing must never look like this.
