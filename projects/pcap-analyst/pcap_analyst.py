#!/usr/bin/env python3
"""
PCAP Traffic Analyst
====================
A minimal, zero-dependency PCAP parser that summarizes captured traffic:
- Total packets, protocols (TCP/UDP/other)
- Top talkers by source IP
- DNS queries (port 53)
- Connections flagged against a sample "known-bad" IP list

Educational tool — only analyze captures you own or have permission to inspect.

Usage:
    python pcap_analyst.py capture.pcap
"""

import argparse
import socket
import struct
import sys
from collections import Counter

# Small demo list — replace with a real threat-intel feed in production
KNOWN_BAD_IPS = {"203.0.113.89", "198.51.100.23"}

ETH_IPV4 = 0x0800
IP_TCP = 6
IP_UDP = 17


def parse_pcap(path):
    packets = []
    with open(path, "rb") as f:
        data = f.read()

    if len(data) < 24:
        raise ValueError("File too small to be a pcap")

    # Global header (24 bytes)
    magic = data[:4]
    if magic == b"\xd4\xc3\xb2\xa1":
        endian = "<"
    elif magic == b"\xa1\xb2\xc3\xd4":
        endian = ">"
    else:
        raise ValueError("Not a pcap file (bad magic number)")

    # network link type at offset 20, 4 bytes
    link_type = struct.unpack(endian + "I", data[20:24])[0]
    if link_type != 1:
        raise ValueError(f"Only Ethernet (link type 1) is supported, got {link_type}")

    offset = 24
    while offset + 16 <= len(data):
        ts_sec, ts_usec, incl_len, orig_len = struct.unpack(
            endian + "IIII", data[offset:offset + 16]
        )
        offset += 16
        pkt = data[offset:offset + incl_len]
        offset += incl_len
        if len(pkt) < 14:
            continue
        packets.append(pkt)
    return packets


def analyze(packets):
    proto_counter = Counter()
    src_ips = Counter()
    dns_queries = []
    flagged = []

    for pkt in packets:
        eth_type = struct.unpack("!H", pkt[12:14])[0]
        if eth_type != ETH_IPV4:
            proto_counter["non-IP"] += 1
            continue

        ip = pkt[14:]
        if len(ip) < 20:
            continue
        version_ihl = ip[0]
        ihl = (version_ihl & 0x0F) * 4
        if len(ip) < ihl:
            continue
        protocol = ip[9]
        src = socket.inet_ntoa(ip[12:16])
        dst = socket.inet_ntoa(ip[16:20])

        proto_counter[protocol] += 1
        src_ips[src] += 1

        if src in KNOWN_BAD_IPS or dst in KNOWN_BAD_IPS:
            flagged.append((src, dst, protocol))

        # DNS (port 53)
        transport = ip[ihl:]
        if protocol == IP_UDP and len(transport) >= 8:
            src_port, dst_port = struct.unpack("!HH", transport[:4])
            if src_port == 53 or dst_port == 53:
                dns_queries.append((src, dst))

    return proto_counter, src_ips, dns_queries, flagged


def proto_name(num):
    return {6: "TCP", 17: "UDP", 1: "ICMP"}.get(num, f"IP-proto-{num}")


def main():
    ap = argparse.ArgumentParser(description="Summarize a pcap capture file.")
    ap.add_argument("pcap", help="Path to a .pcap file")
    args = ap.parse_args()

    try:
        packets = parse_pcap(args.pcap)
    except (FileNotFoundError, ValueError) as exc:
        print(f"Error: {exc}")
        sys.exit(1)

    proto_counter, src_ips, dns_queries, flagged = analyze(packets)

    print(f"PCAP Traffic Analyst — {args.pcap}")
    print(f"Total packets: {len(packets)}")
    print("-" * 45)
    print("Protocols:")
    for num, count in proto_counter.most_common():
        print(f"  {proto_name(num):<12} {count}")
    print("-" * 45)
    print("Top talkers (source IP):")
    for ip, count in src_ips.most_common(10):
        mark = "  ⚠ KNOWN-BAD" if ip in KNOWN_BAD_IPS else ""
        print(f"  {ip:<18} {count}{mark}")
    print("-" * 45)
    print(f"DNS queries (port 53): {len(dns_queries)}")
    for src, dst in dns_queries[:10]:
        print(f"  {src} -> {dst}")
    print("-" * 45)
    print(f"Flagged connections (known-bad IPs): {len(flagged)}")
    for s, d, p in flagged:
        print(f"  {s} -> {d} ({proto_name(p)})")


if __name__ == "__main__":
    main()
