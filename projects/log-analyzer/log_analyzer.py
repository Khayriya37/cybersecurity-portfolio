#!/usr/bin/env python3
"""
Simple authentication log analyzer.

Flags source IPs with repeated failed login attempts — a potential
indicator of brute-force activity. For educational/admin use only.
"""

import argparse
import re
import sys
from collections import Counter

# Matches lines like: "Failed password for invalid user admin from 192.168.1.10 port 2222 ssh2"
FAILED_LOGIN_RE = re.compile(r"from\s+(\d{1,3}(?:\.\d{1,3}){3})")


def analyze(path: str, threshold: int) -> Counter:
    failures = Counter()
    with open(path, "r", errors="ignore") as f:
        for line in f:
            if "failed" in line.lower() and ("password" in line.lower() or "authentication" in line.lower()):
                m = FAILED_LOGIN_RE.search(line)
                if m:
                    failures[m.group(1)] += 1
    return failures


def main() -> None:
    parser = argparse.ArgumentParser(description="Analyze auth logs for brute-force patterns.")
    parser.add_argument("logfile", help="Path to the authentication log file")
    parser.add_argument(
        "--threshold", type=int, default=5, help="Failed-login threshold to flag an IP (default: 5)"
    )
    args = parser.parse_args()

    try:
        failures = analyze(args.logfile, args.threshold)
    except FileNotFoundError:
        print(f"Error: file not found: {args.logfile}")
        sys.exit(1)

    flagged = {ip: c for ip, c in failures.items() if c >= args.threshold}

    print(f"Failed-login analysis: {args.logfile}")
    print(f"Threshold: {args.threshold} attempts")
    print("-" * 40)
    if not flagged:
        print("No IPs exceeded the threshold.")
    else:
        print(f"{'IP ADDRESS':<18} {'FAILED ATTEMPTS':<16}")
        print("-" * 40)
        for ip, count in sorted(flagged.items(), key=lambda x: -x[1]):
            print(f"{ip:<18} {count:<16}")
        print("-" * 40)
        print(f"⚠️  {len(flagged)} IP(s) flagged for possible brute-force activity.")


if __name__ == "__main__":
    main()
