#!/usr/bin/env python3
"""
Simple SIEM Dashboard Generator
===============================
Reads an authentication log (auth.log style) and generates an HTML report:
- Failed-login counts by source IP
- Brute-force alerts (IPs above threshold)
- Top targeted usernames
- Success vs failure summary

For educational/admin use on logs you are authorized to review.
"""

import argparse
import html
import re
import sys
from collections import Counter

FAILED_RE = re.compile(
    r"Failed password for(?: invalid user)? (?P<user>\S+) from (?P<ip>\d{1,3}(?:\.\d{1,3}){3})"
)
ACCEPTED_RE = re.compile(
    r"Accepted password for (?P<user>\S+) from (?P<ip>\d{1,3}(?:\.\d{1,3}){3})"
)


def parse(path):
    failed = Counter()
    failed_by_user = Counter()
    accepted = Counter()
    lines = 0
    with open(path, "r", errors="ignore") as f:
        for line in f:
            lines += 1
            m = FAILED_RE.search(line)
            if m:
                failed[m.group("ip")] += 1
                failed_by_user[m.group("user")] += 1
            else:
                m2 = ACCEPTED_RE.search(line)
                if m2:
                    accepted[m2.group("ip")] += 1
    return lines, failed, failed_by_user, accepted


def build_html(lines, failed, failed_by_user, accepted, threshold):
    ip_rows = ""
    for ip, count in failed.most_common():
        alert = " <span class='alert'>⚠ BRUTE-FORCE</span>" if count >= threshold else ""
        ip_rows += f"<tr><td>{html.escape(ip)}</td><td>{count}</td><td>{alert}</td></tr>"

    user_rows = ""
    for user, count in failed_by_user.most_common(10):
        user_rows += f"<tr><td>{html.escape(user)}</td><td>{count}</td></tr>"

    return f"""<!DOCTYPE html>
<html><head><meta charset="utf-8"><title>SIEM Dashboard</title>
<style>
body{{font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;max-width:960px;margin:2rem auto;padding:0 1rem;line-height:1.6;color:#222}}
h1{{color:#1a3a5c}} h2{{color:#1a3a5c;border-bottom:2px solid #eef2f7;padding-bottom:.4rem}}
table{{border-collapse:collapse;width:100%;margin:1rem 0}}
th,td{{border:1px solid #ccc;padding:.55rem;text-align:left}}
th{{background:#eef2f7}}
.card{{background:#f7f9fc;border:1px solid #e2e7ed;border-radius:.6rem;padding:1rem;margin:1rem 0}}
.alert{{color:#b00020;font-weight:bold}}
.ok{{color:#0a7a0a}}
.mono{{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:.9rem}}
</style></head>
<body>
<h1>🛡️ Simple SIEM Dashboard</h1>
<div class="card">
<p><strong>Total lines parsed:</strong> {lines}</p>
<p><strong>Unique IPs with failed logins:</strong> {len(failed)}</p>
<p><strong>Unique IPs with successful logins:</strong> {len(accepted)}</p>
<p class="ok"><strong>Brute-force threshold:</strong> {threshold} failed attempts</p>
</div>

<h2>Failed Logins by Source IP</h2>
<table>
<tr><th>IP Address</th><th>Failed Attempts</th><th>Alert</th></tr>
{ip_rows or "<tr><td colspan=3>No failed logins found.</td></tr>"}
</table>

<h2>Top Targeted Usernames</h2>
<table>
<tr><th>Username</th><th>Failed Attempts</th></tr>
{user_rows or "<tr><td colspan=2>—</td></tr>"}
</table>

<p class="mono"><em>Generated for educational purposes. Review logs you are authorized to access.</em></p>
</body></html>"""


def main():
    ap = argparse.ArgumentParser(description="Generate an HTML SIEM report from an auth log.")
    ap.add_argument("logfile")
    ap.add_argument("-o", "--output", default="siem_report.html")
    ap.add_argument("--threshold", type=int, default=5,
                    help="Failed-attempts threshold to flag brute-force (default: 5)")
    args = ap.parse_args()

    try:
        lines, failed, failed_by_user, accepted = parse(args.logfile)
    except FileNotFoundError:
        print(f"Error: {args.logfile} not found")
        sys.exit(1)

    report = build_html(lines, failed, failed_by_user, accepted, args.threshold)
    with open(args.output, "w", encoding="utf-8") as f:
        f.write(report)

    flagged = [ip for ip, c in failed.items() if c >= args.threshold]
    print(f"Report written to {args.output}")
    print(f"Unique failing IPs: {len(failed)}")
    print(f"{len(flagged)} IP(s) at/above threshold ({args.threshold}): {', '.join(flagged) or 'none'}")


if __name__ == "__main__":
    main()
