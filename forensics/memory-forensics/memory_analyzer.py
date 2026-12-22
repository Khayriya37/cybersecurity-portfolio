#!/usr/bin/env python3
"""
Memory Forensics Analyzer
-------------------------
Educational tool that scans a raw memory dump for processes, network
connections, and suspicious artifacts.

Only analyze memory dumps you own or have explicit written authorization to examine.
"""

import re
import sys
import os
import hashlib

KNOWN_BAD_IPS = {"203.0.113.89", "198.51.100.23"}

PROC_RE = re.compile(rb"PROC:\s+(\S+)\s+PID=(\d+)\s+PPID=(\d+)(?:\s+PATH=(.*?))?(?=\x00|\n|$)")
CONN_RE = re.compile(rb"CONN:\s+TCP\s+([\d.]+):(\d+)\s+->\s+([\d.]+):(\d+)")
SUSPICIOUS_RE = re.compile(rb"MALWARE_SUSPICIOUS|REG:.*Run|svchost\.exe.*Temp")


def extract_strings(data, min_length=4):
    """Extract ASCII strings of at least min_length bytes."""
    strings = []
    current = bytearray()
    for b in data:
        if 32 <= b < 127:
            current.append(b)
        else:
            if len(current) >= min_length:
                strings.append(bytes(current))
            current = bytearray()
    if len(current) >= min_length:
        strings.append(bytes(current))
    return strings


def analyze(dump_path):
    with open(dump_path, "rb") as f:
        data = f.read()

    print(f"Memory Forensic Analysis — {dump_path}")
    print(f"Size: {len(data)} bytes")
    print(f"SHA-256: {hashlib.sha256(data).hexdigest()}")
    print("-" * 55)

    strings = extract_strings(data)

    # Processes
    print("\nRunning Processes:")
    procs = []
    for s in strings:
        m = PROC_RE.search(s)
        if m:
            name, pid, ppid, path = m.group(1).decode(), m.group(2).decode(), m.group(3).decode(), (m.group(4) or b"").decode()
            procs.append((pid, ppid, name, path))
            flag = " <-- SUSPICIOUS (Temp path)" if "Temp" in path else ""
            print(f"  PID={pid} PPID={ppid}  {name.decode()}{flag}")

    # Network connections
    print("\nNetwork Connections:")
    conns = []
    for s in strings:
        m = CONN_RE.search(s)
        if m:
            lip, lport, rip, rport = m.group(1).decode(), m.group(2).decode(), m.group(3).decode(), m.group(4).decode()
            conns.append((lip, lport, rip, rport))
            flag = " <-- KNOWN-BAD IP" if rip in KNOWN_BAD_IPS else ""
            print(f"  TCP {lip}:{lport} -> {rip}:{rport}{flag}")

    # Suspicious artifacts
    print("\nSuspicious Artifacts:")
    suspicious = 0
    for s in strings:
        if SUSPICIOUS_RE.search(s):
            print(f"  [!] {s.decode(errors='ignore')[:100]}")
            suspicious += 1
    if suspicious == 0:
        print("  None found.")

    print("-" * 55)
    print(f"Summary: {len(procs)} process(es), {len(conns)} connection(s), {suspicious} suspicious artifact(s).")


def main():
    if len(sys.argv) != 2:
        print(f"Usage: {sys.argv[0]} <memory_dump.bin>")
        sys.exit(1)
    analyze(sys.argv[1])


if __name__ == "__main__":
    main()
