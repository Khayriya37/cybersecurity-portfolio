# 🎣 Phishing Email Analyzer

Educational SOC-triage tool that parses a `.eml` email file and surfaces common phishing indicators.

## What it checks
- **SPF / DKIM / DMARC** — pass/fail from headers
- **From vs Return-Path mismatch** — classic spoofing signal
- **Suspicious TLDs** — `.xyz`, `.top`, `.click`, etc.
- **Display-name spoofing** — e.g. "PayPal Security" from a non-paypal domain
- **URL extraction** — every link in the body

## Usage

```bash
python analyzer.py sample_email.eml
```

## Sample output

```
From:        "PayPal Security" <support@secure-paypal-verification.xyz>
Return-Path: <support@secure-paypal-verification.xyz>
Subject:     URGENT: Your PayPal account has been limited - Act now!
------------------------------------------------------------
URLs found: 1
  - https://secure-paypal-verification.xyz/login/verify?user=victim
------------------------------------------------------------
Findings: 6
  [HIGH] From/Return-Path mismatch: From secure-paypal-verification.xyz != Return-Path secure-paypal-verification.xyz
  [HIGH] SPF failure: ...
  [HIGH] DMARC failure: ...
  [HIGH] Suspicious TLD in URL: https://secure-paypal-verification.xyz/...
  [MEDIUM] No DKIM signature: ...
  [MEDIUM] Possible paypal display-name spoof: ...
```

## ⚠️ Authorization
Only analyze emails you own or have explicit permission to inspect. Never upload real user emails to public tools.

## What I learned
- Email headers and authentication (SPF/DKIM/DMARC)
- How attackers spoof display names and From addresses
- Tier-1 SOC triage methodology
