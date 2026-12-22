#!/usr/bin/env python3
"""
Phishing Email Analyzer
=======================
Educational SOC-triage tool. Parses a .eml file and surfaces common
phishing indicators: SPF/DKIM/DMARC results, From/Return-Path mismatches,
suspicious display names, and extracted URLs.

Only analyze emails you own or have explicit permission to inspect.
"""

import email
import re
import sys
from email.policy import default
from urllib.parse import urlparse

SUSPICIOUS_TLDS = {".xyz", ".top", ".buzz", ".click", ".link"}
URL_RE = re.compile(r"https?://[^\s<>\"]+", re.IGNORECASE)
BRANDS = ["paypal", "microsoft", "apple", "amazon", "linkedin", "netflix", "chase", "dhl"]


def load_email(path):
    with open(path, "rb") as f:
        return email.message_from_binary_file(f, policy=default)


def header(msg, name):
    return msg.get(name, "")


def extract_urls(msg):
    urls = set()
    for part in msg.walk():
        ctype = part.get_content_type()
        if ctype in ("text/plain", "text/html"):
            urls.update(URL_RE.findall(part.get_content() or ""))
    return sorted(urls)


def _domain(addr):
    m = re.search(r"@([\w.-]+)", addr or "")
    return m.group(1) if m else ""


def analyze(path):
    msg = load_email(path)

    from_hdr = header(msg, "From")
    return_path = header(msg, "Return-Path")
    reply_to = header(msg, "Reply-To")
    subject = header(msg, "Subject")
    auth_results = header(msg, "Authentication-Results")
    spf = header(msg, "Received-SPF")
    dkim = header(msg, "DKIM-Signature")

    findings = []

    # From vs Return-Path mismatch
    if return_path and from_hdr:
        fd = _domain(from_hdr)
        rd = _domain(return_path.strip("<>"))
        if fd and rd and fd.lower() != rd.lower():
            findings.append(("HIGH", "From/Return-Path mismatch",
                             f"From {fd} != Return-Path {rd}"))

    # SPF
    if spf:
        low = spf.lower()
        if "fail" in low or "softfail" in low:
            findings.append(("HIGH", "SPF failure", spf))
        elif "pass" in low:
            findings.append(("INFO", "SPF pass", spf))
    else:
        findings.append(("MEDIUM", "No Received-SPF header", "SPF not recorded"))

    # DKIM
    if dkim:
        findings.append(("INFO", "DKIM signature present", "DKIM-Signature header found"))
    else:
        findings.append(("MEDIUM", "No DKIM signature", "DKIM-Signature header missing"))

    # DMARC
    low_auth = auth_results.lower()
    if "dmarc" in low_auth:
        if "fail" in low_auth:
            findings.append(("HIGH", "DMARC failure", auth_results))
        else:
            findings.append(("INFO", "DMARC present", auth_results))
    else:
        findings.append(("MEDIUM", "No DMARC in Authentication-Results", "DMARC not recorded"))

    # Suspicious TLDs in URLs
    for url in extract_urls(msg):
        netloc = urlparse(url).netloc
        for tld in SUSPICIOUS_TLDS:
            if netloc.endswith(tld):
                findings.append(("HIGH", "Suspicious TLD in URL", url))
                break

    # Display-name brand spoofing
    for brand in BRANDS:
        if brand in from_hdr.lower():
            dom = _domain(from_hdr)
            if dom and brand not in dom.lower():
                findings.append(("MEDIUM", f"Possible {brand} display-name spoof", from_hdr))
            break

    return {
        "from": from_hdr,
        "return_path": return_path,
        "reply_to": reply_to,
        "subject": subject,
        "urls": extract_urls(msg),
        "findings": findings,
    }


def main():
    if len(sys.argv) != 2:
        print(f"Usage: {sys.argv[0]} <email.eml>")
        sys.exit(1)

    r = analyze(sys.argv[1])
    print(f"From:        {r['from']}")
    print(f"Return-Path: {r['return_path']}")
    print(f"Reply-To:    {r['reply_to']}")
    print(f"Subject:     {r['subject']}")
    print("-" * 60)
    print(f"URLs found: {len(r['urls'])}")
    for u in r["urls"]:
        print(f"  - {u}")
    print("-" * 60)
    print(f"Findings: {len(r['findings'])}")
    for level, title, detail in r["findings"]:
        print(f"  [{level}] {title}: {detail}")


if __name__ == "__main__":
    main()
