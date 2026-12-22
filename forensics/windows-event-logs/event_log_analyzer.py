#!/usr/bin/env python3
"""
Windows Event Log Forensic Analyzer
-----------------------------------
Educational tool that parses synthetic Windows Security/System event logs,
reconstructs a timeline, and detects brute-force patterns.

Only analyze logs from systems you administer or have explicit permission to review.
"""

import re
import sys
import os
import hashlib
from collections import Counter

# Matches: YYYY-MM-DD HH:MM:SS Channel EventID Message...
LINE_RE = re.compile(
    r"^(?P<ts>\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})\s+"
    r"(?P<channel>\w+)\s+(?P<eid>\d+)\s+(?P<msg>.*)$"
)

FAILED_RE = re.compile(r"failed to log on.*Account:\s*(?P<user>\S+)\s+Source:\s*(?P<ip>\S+)")
SUCCESS_RE = re.compile(r"successfully logged on.*Account:\s*(?P<user>\S+)\s+Source:\s*(?P<ip>\S+)")
PROCESS_RE = re.compile(r"new process has been created.*Process:\s*(?P<proc>\S+).*Parent:\s*(?P<parent>\S+)")


def analyze(path, threshold):
    events = []
    with open(path, "r", errors="ignore") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            m = LINE_RE.match(line)
            if not m:
                continue
            events.append(m.groupdict())
    return events


def main():
    import argparse
    ap = argparse.ArgumentParser(description="Analyze Windows event logs.")
    ap.add_argument("logfile")
    ap.add_argument("--threshold", type=int, default=5,
                    help="Failed-login threshold for brute-force flag (default: 5)")
    args = ap.parse_args()

    try:
        events = analyze(args.logfile, args.threshold)
    except FileNotFoundError:
        print(f"Error: {args.logfile} not found")
        sys.exit(1)

    print(f"Windows Event Log Forensic Analysis")
    print(f"File: {args.logfile} | Events parsed: {len(events)}")
    print(f"File SHA-256: {hashlib.sha256(open(args.logfile, 'rb').read()).hexdigest()}")
    print("-" * 55)

    print("\nTimeline:")
    for e in events:
        print(f"  [{e['ts']}] {e['eid']}  {e['msg'][:80]}")

    # Brute-force detection
    failed_by_ip = Counter()
    failed_by_user = Counter()
    success_logins = []

    for e in events:
        fm = FAILED_RE.search(e["msg"])
        if fm:
            failed_by_ip[fm.group("ip")] += 1
            failed_by_user[fm.group("user")] += 1
        sm = SUCCESS_RE.search(e["msg"])
        if sm:
            success_logins.append((sm.group("user"), sm.group("ip")))

    print("-" * 55)
    print(f"\nFailed logins by source IP (threshold >= {args.threshold}):")
    flagged = False
    for ip, count in failed_by_ip.most_common():
        mark = " <-- BRUTE-FORCE" if count >= args.threshold else ""
        if count >= args.threshold:
            flagged = True
        print(f"  {ip}: {count}{mark}")

    print(f"\nTop targeted usernames:")
    for user, count in failed_by_user.most_common(10):
        print(f"  {user}: {count}")

    print(f"\nSuccessful logons:")
    for user, ip in success_logins:
        print(f"  {user} from {ip}")

    if flagged:
        print(f"\n[!] Brute-force activity detected against threshold {args.threshold}.")
    print("-" * 55)


if __name__ == "__main__":
    main()
