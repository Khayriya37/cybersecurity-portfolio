#!/usr/bin/env python3
"""
PCAP Network Forensics Analyzer
-------------------------------
Educational tool that parses a PCAP, builds a timeline, carves payloads,
hashes extracted evidence, and flags connections to known-bad IPs.

Only analyze captures you own or have explicit written authorization to inspect.
"""

import argparse
import socket
import struct
import sys
import os
import hashlib
from collections import Counter

ETH_IPV4 = 0x0800
IP_TCP = 6
IP_UDP = 17
KNOWN_BAD_IPS = {"203.0.113.89", "198.51.100.23"}


def parse_pcap(path):
    packets = []
    with open(path, "rb") as f:
        data = f.read()
    if len(data) < 24:
        raise ValueError("File too small to be a pcap")
    magic = data[:4]
    endian = "<" if magic == b"\xd4\xc3\xb2\xa1" else ">"
    link_type = struct.unpack(endian + "I", data[20:24])[0]
    if link_type != 1:
        raise ValueError(f"Only Ethernet (link type 1) supported, got {link_type}")
    offset = 24
    ts_sec = 0
    while offset + 16 <= len(data):
        ts_sec, ts_usec, incl_len, orig_len = struct.unpack(endian + "IIII", data[offset:offset + 16])
        offset += 16
        pkt = data[offset:offset + incl_len]
        offset += incl_len
        if len(pkt) < 14:
            continue
        packets.append((ts_sec, pkt))
    return packets


def analyze(packets):
    timeline = []
    payloads = []
    flagged = []
    proto_counter = Counter()

    for idx, (ts, pkt) in enumerate(packets):
        eth_type = struct.unpack("!H", pkt[12:14])[0]
        if eth_type != ETH_IPV4:
            proto_counter["non-IP"] += 1
            timeline.append((ts, idx, "NON-IP", "-", "-", "-", "-"))
            continue

        ip = pkt[14:]
        if len(ip) < 20:
            continue
        ihl = (ip[0] & 0x0F) * 4
        protocol = ip[9]
        src = socket.inet_ntoa(ip[12:16])
        dst = socket.inet_ntoa(ip[16:20])
        proto_name = {6: "TCP", 17: "UDP", 1: "ICMP"}.get(protocol, f"IP-{protocol}")
        proto_counter[proto_name] += 1

        transport = ip[ihl:]
        sport = dport = "-"
        if len(transport) >= 4:
            sport, dport = struct.unpack("!HH", transport[:4])

        timeline.append((ts, idx, proto_name, src, sport, dst, dport))
        payloads.append((idx, transport[8:] if len(transport) > 8 else b""))

        if src in KNOWN_BAD_IPS or dst in KNOWN_BAD_IPS:
            flagged.append((ts, src, dst, proto_name))

    return timeline, payloads, proto_counter, flagged


def main():
    ap = argparse.ArgumentParser(description="Forensic PCAP analyzer.")
    ap.add_argument("pcap", help="Path to a .pcap file")
    ap.add_argument("-o", "--output", default="carved", help="Directory for carved evidence")
    args = ap.parse_args()

    try:
        packets = parse_pcap(args.pcap)
    except (FileNotFoundError, ValueError) as exc:
        print(f"Error: {exc}")
        sys.exit(1)

    timeline, payloads, proto_counter, flagged = analyze(packets)

    print(f"Network Forensic Analysis — {args.pcap}")
    print(f"Total packets: {len(packets)}")
    print(f"Capture SHA-256: {hashlib.sha256(open(args.pcap, 'rb').read()).hexdigest()}")
    print("-" * 55)
    print("Protocols:")
    for p, c in proto_counter.most_common():
        print(f"  {p:<10} {c}")

    print("-" * 55)
    print("Timeline:")
    for ts, idx, proto, src, sport, dst, dport in timeline:
        print(f"  [{ts}]  #{idx:<3} {proto:<6} {src}:{sport} -> {dst}:{dport}")

    # Carve payloads
    os.makedirs(args.output, exist_ok=True)
    carved = 0
    for idx, payload in payloads:
        if payload:
            out_path = os.path.join(args.output, f"carved_payload_{idx}.bin")
            with open(out_path, "wb") as f:
                f.write(payload)
            print(f"  [CARVED] {out_path}  SHA-256: {hashlib.sha256(payload).hexdigest()}")
            carved += 1

    print("-" * 55)
    print(f"Carved evidence: {carved} file(s) in ./{args.output}/")
    print(f"Flagged connections (known-bad IPs): {len(flagged)}")
    for ts, s, d, p in flagged:
        print(f"  [{ts}] {s} -> {d} ({p})")


if __name__ == "__main__":
    main()
