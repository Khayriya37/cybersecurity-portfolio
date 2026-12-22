#!/usr/bin/env python3
"""
Generates a synthetic memory dump for memory_analyzer.py.
Educational use only — contains no real evidence.
"""

import os
import random

SIZE = 1024 * 1024  # 1 MB synthetic dump

# Artifacts to embed (as ASCII strings)
ARTIFACTS = [
    b"PROC: explorer.exe PID=1234 PPID=567",
    b"PROC: cmd.exe PID=5678 PPID=1234",
    b"PROC: svchost.exe PID=9101 PPID=567 PATH=C:\\Users\\user\\AppData\\Local\\Temp\\svchost.exe",
    b"CONN: TCP 192.168.1.10:49152 -> 203.0.113.89:443",
    b"CONN: TCP 192.168.1.10:49153 -> 198.51.100.23:22",
    b"MALWARE_SUSPICIOUS: svchost.exe running from %TEMP%",
    b"REG: HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Run -> evil.exe",
]


def build_dump():
    data = bytearray(os.urandom(SIZE))
    # Embed artifacts at pseudo-random offsets
    step = SIZE // len(ARTIFACTS)
    for i, art in enumerate(ARTIFACTS):
        off = i * step + 100
        data[off:off + len(art)] = art
    return bytes(data)


def main():
    path = os.path.join(os.path.dirname(__file__), "sample_memory.bin")
    dump = build_dump()
    with open(path, "wb") as f:
        f.write(dump)
    print(f"Wrote {path} ({len(dump)} bytes)")


if __name__ == "__main__":
    main()
