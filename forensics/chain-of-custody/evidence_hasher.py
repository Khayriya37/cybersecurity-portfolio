#!/usr/bin/env python3
"""
Evidence Hasher & Chain-of-Custody Logger
-----------------------------------------
Educational tool that computes SHA-256/MD5 hashes of evidence files and
logs chain-of-custody entries to CSV.

Only handle evidence you own or have explicit written authorization to examine.
"""

import argparse
import csv
import hashlib
import os
import sys
from datetime import datetime, timezone


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(8192), b""):
            h.update(chunk)
    return h.hexdigest()


def md5_file(path):
    h = hashlib.md5()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(8192), b""):
            h.update(chunk)
    return h.hexdigest()


def main():
    ap = argparse.ArgumentParser(description="Hash evidence files and log chain of custody.")
    ap.add_argument("path", help="Evidence file or directory to hash")
    ap.add_argument("--log", default="custody_log.csv", help="Chain-of-custody CSV log path")
    ap.add_argument("--case", default="CASE-UNKNOWN", help="Case number")
    ap.add_argument("--examiner", default="examiner", help="Examiner name")
    ap.add_argument("--action", default="Collected", help="Custody action (Collected/Transferred/Analyzed/Stored)")
    args = ap.parse_args()

    # Collect files
    if os.path.isdir(args.path):
        files = []
        for root, _, names in os.walk(args.path):
            for n in names:
                files.append(os.path.join(root, n))
    else:
        files = [args.path]

    if not files:
        print("No files found.")
        sys.exit(1)

    # Write/append custody log
    write_header = not os.path.exists(args.log)
    with open(args.log, "a", newline="") as f:
        writer = csv.writer(f)
        if write_header:
            writer.writerow(["timestamp", "case_number", "evidence_id", "file_path", "sha256", "md5", "examiner", "action"])

        for fp in files:
            evidence_id = os.path.basename(fp)
            sha = sha256_file(fp)
            md5 = md5_file(fp)
            ts = datetime.now(timezone.utc).isoformat()
            writer.writerow([ts, args.case, evidence_id, fp, sha, md5, args.examiner, args.action])
            print(f"[LOGGED] {fp}")
            print(f"         SHA-256: {sha}")
            print(f"         MD5:     {md5}")

    print(f"\nChain-of-custody log updated: {args.log}")


if __name__ == "__main__":
    main()
