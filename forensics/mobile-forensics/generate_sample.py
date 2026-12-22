#!/usr/bin/env python3
"""
Generates synthetic SQLite mobile backup databases for mobile_forensics.py.
Educational use only — contains no real evidence.
"""

import sqlite3
import os

BACKUP = os.path.join(os.path.dirname(__file__), "backup")


def create_dbs():
    os.makedirs(BACKUP, exist_ok=True)

    # SMS database
    sms = sqlite3.connect(os.path.join(BACKUP, "sms.db"))
    sms.execute("CREATE TABLE sms (id INTEGER, address TEXT, body TEXT, date TEXT, type TEXT)")
    sms.executemany(
        "INSERT INTO sms VALUES (?,?,?,?,?)",
        [
            (1, "+1-555-0100", "Are you available for a call?", "2026-12-23 14:30:01", "incoming"),
            (2, "+1-555-0100", "Yes, call me at 3pm.", "2026-12-23 14:32:15", "outgoing"),
            (3, "+1-555-0999", "Urgent: payment required", "2026-12-23 15:10:00", "incoming"),
            (4, "+1-555-0999", "Do not reply to this number", "2026-12-23 15:11:05", "incoming"),
        ],
    )
    sms.commit()
    sms.close()

    # Call log database
    calls = sqlite3.connect(os.path.join(BACKUP, "call_log.db"))
    calls.execute("CREATE TABLE calls (id INTEGER, number TEXT, type TEXT, duration INTEGER, date TEXT)")
    calls.executemany(
        "INSERT INTO calls VALUES (?,?,?,?,?)",
        [
            (1, "+1-555-0100", "OUTGOING", 184, "2026-12-23 15:00:02"),
            (2, "+1-555-0999", "MISSED", 0, "2026-12-23 15:05:00"),
            (3, "+1-555-0100", "INCOMING", 45, "2026-12-23 15:30:10"),
        ],
    )
    calls.commit()
    calls.close()

    # Contacts database
    contacts = sqlite3.connect(os.path.join(BACKUP, "contacts.db"))
    contacts.execute("CREATE TABLE contacts (id INTEGER, name TEXT, phone TEXT)")
    contacts.executemany(
        "INSERT INTO contacts VALUES (?,?,?)",
        [
            (1, "Alice Smith", "+1-555-0100"),
            (2, "Unknown Caller", "+1-555-0999"),
            (3, "Bob Jones", "+1-555-0200"),
            (4, "Carol Lee", "+1-555-0300"),
            (5, "David Kim", "+1-555-0400"),
        ],
    )
    contacts.commit()
    contacts.close()

    print(f"Wrote synthetic mobile backup to {BACKUP}/")


if __name__ == "__main__":
    create_dbs()
