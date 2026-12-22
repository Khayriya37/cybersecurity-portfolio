#!/usr/bin/env python3
"""
Security Headers Report Card
============================
Fetches the HTTP response headers for a domain and grades its
security-header posture (A–F) with plain-language remediation tips.

Only scan domains you own or have explicit written permission to test.
"""

import argparse
import sys
import urllib.error
import urllib.request

HEADERS = {
    "content-security-policy": "Content-Security-Policy (CSP)",
    "strict-transport-security": "Strict-Transport-Security (HSTS)",
    "x-content-type-options": "X-Content-Type-Options",
    "x-frame-options": "X-Frame-Options",
    "referrer-policy": "Referrer-Policy",
    "permissions-policy": "Permissions-Policy",
}

GRADES = {6: "A", 5: "B", 4: "C", 3: "D", 2: "E", 1: "F", 0: "F"}

TIPS = {
    "content-security-policy": "Add Content-Security-Policy to restrict inline scripts and trusted resource sources.",
    "strict-transport-security": "Add Strict-Transport-Security to force browsers to use HTTPS only.",
    "x-content-type-options": "Add X-Content-Type-Options: nosniff to prevent MIME-type sniffing.",
    "x-frame-options": "Add X-Frame-Options: DENY or SAMEORIGIN to prevent clickjacking.",
    "referrer-policy": "Add Referrer-Policy to control how much referrer information is leaked.",
    "permissions-policy": "Add Permissions-Policy to restrict browser features (camera, geolocation, microphone, etc.).",
}


def fetch(url):
    req = urllib.request.Request(url, headers={"User-Agent": "Security-Headers-Report/1.0"})
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            return {k.lower(): v for k, v in resp.headers.items()}
    except Exception as exc:
        print(f"Error fetching {url}: {exc}")
        sys.exit(1)


def main():
    ap = argparse.ArgumentParser(description="Grade a domain's security HTTP headers.")
    ap.add_argument("url", help="Target URL (e.g. https://example.com)")
    args = ap.parse_args()

    headers = fetch(args.url)
    score = 0

    print(f"Security Headers Report Card — {args.url}")
    print("-" * 55)
    for key, label in HEADERS.items():
        val = headers.get(key)
        present = val is not None
        if present:
            score += 1
        mark = "✅" if present else "❌"
        line = f"  {mark} {label}"
        if present:
            line += f": {val}"
        else:
            line += " — missing"
        print(line)

    grade = GRADES.get(score, "F")
    print("-" * 55)
    print(f"Grade: {grade} ({score}/{len(HEADERS)})")
    print()

    missing = [k for k, v in HEADERS.items() if k not in headers]
    if missing:
        print("Remediation:")
        for key in missing:
            print(f"  • {TIPS[key]}")
    else:
        print("🎉 All core security headers are present.")


if __name__ == "__main__":
    main()
