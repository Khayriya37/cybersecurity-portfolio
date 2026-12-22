#!/usr/bin/env python3
"""
Generates synthetic Windows event logs for event_log_analyzer.py.
Educational use only — contains no real evidence.
"""

import os

SECURITY_LOG = """2026-12-23 08:00:01 Security 4624 An account was successfully logged on. Account: administrator Source: 198.51.100.23
2026-12-23 08:00:02 Security 4625 An account failed to log on. Account: admin Source: 198.51.100.23
2026-12-23 08:00:03 Security 4625 An account failed to log on. Account: root Source: 198.51.100.23
2026-12-23 08:00:04 Security 4625 An account failed to log on. Account: test Source: 198.51.100.23
2026-12-23 08:00:05 Security 4625 An account failed to log on. Account: admin Source: 198.51.100.23
2026-12-23 08:00:06 Security 4624 An account was successfully logged on. Account: administrator Source: 10.0.0.5
2026-12-23 08:05:00 Security 4625 An account failed to log on. Account: admin Source: 203.0.113.89
2026-12-23 08:05:01 Security 4625 An account failed to log on. Account: root Source: 203.0.113.89
2026-12-23 08:05:02 Security 4625 An account failed to log on. Account: admin Source: 203.0.113.89
2026-12-23 08:05:03 Security 4625 An account failed to log on. Account: guest Source: 203.0.113.89
2026-12-23 08:05:04 Security 4625 An account failed to log on. Account: admin Source: 203.0.113.89
2026-12-23 08:05:05 Security 4624 An account was successfully logged on. Account: deploy Source: 10.0.0.5
2026-12-23 08:10:00 Security 4688 A new process has been created. Process: cmd.exe Parent: explorer.exe User: administrator
2026-12-23 08:10:01 Security 4688 A new process has been created. Process: powershell.exe Parent: cmd.exe User: administrator
"""

SYSTEM_LOG = """2026-12-23 08:00:00 System 6005 The event log service was started.
2026-12-23 08:00:01 System 7036 The Windows Security Service entered the running state.
2026-12-23 08:05:00 System 7031 The Windows Update Service terminated unexpectedly.
"""


def main():
    d = os.path.dirname(__file__)
    with open(os.path.join(d, "sample_security.log"), "w") as f:
        f.write(SECURITY_LOG)
    with open(os.path.join(d, "sample_system.log"), "w") as f:
        f.write(SYSTEM_LOG)
    print(f"Wrote {d}/sample_security.log and sample_system.log")


if __name__ == "__main__":
    main()
