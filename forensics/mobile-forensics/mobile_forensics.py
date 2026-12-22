#!/usr/bin/env python3
"""
Mobile Forensics Analyzer (Simulated)
-------------------------------------
Educational tool that parses synthetic mobile backup SQLite databases
(SMS, call logs, contacts) and extracts communication artifacts.

Only analyze devices/backups you own or have explicit written authorization to examine.
"""

import sqlite3
import sys
import os


def analyze_sms(path):
    conn = sqlite3.connect(path)
    rows = conn.execute("SELECT date, address, body, type FROM sms ORDER BY date").fetchall()
    conn.close()
    return rows


def analyze_calls(path):
    conn = sqlite3.connect(path)
    rows = conn.execute("SELECT date, number, type, duration FROM calls ORDER BY date").fetchall()
    conn.close()
    return rows


def analyze_contacts(path):
    conn = sqlite3.connect(path)
    rows = conn.execute("SELECT name, phone FROM contacts ORDER BY name").fetchall()
    conn.close()
    return rows


def main():
    if len(sys.argv) != 2:
        print(f"Usage: {sys.argv[0]} <backup_directory/>")
        sys.exit(1)

    backup = sys.argv[1]
    if not os.path.isdir(backup):
        print(f"Error: {backup} is not a directory")
        sys.exit(1)

    print(f"Mobile Forensic Analysis — {backup}")
    print("-" * 55)

    sms_path = os.path.join(backup, "sms.db")
    calls_path = os.path.join(backup, "call_log.db")
    contacts_path = os.path.join(backup, "contacts.db")

    sms = analyze_sms(sms_path) if os.path.exists(sms_path) else []
    calls = analyze_calls(calls_path) if os.path.exists(calls_path) else []
    contacts = analyze_contacts(contacts_path) if os.path.exists(contacts_path) else []

    print(f"\nsms.db: {len(sms)} message(s)")
    print("SMS Timeline:")
    for date, address, body, mtype in sms:
        arrow = "<-" if mtype == "incoming" else "->"
        print(f"  [{date}] {address} {arrow} {body[:60]}")

    print(f"\ncall_log.db: {len(calls)} call(s)")
    print("Call Logs:")
    for date, number, ctype, duration in calls:
        print(f"  [{date}] {number}  {ctype:<9} {duration}s")

    print(f"\ncontacts.db: {len(contacts)} contact(s)")
    print("Contacts:")
    for name, phone in contacts:
        print(f"  {name}: {phone}")

    print("-" * 55)


if __name__ == "__main__":
    main()
