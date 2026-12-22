#!/usr/bin/env python3
"""
Generates a minimal sample .pcap for testing pcap_analyst.py.
Contains two fake IPv4 packets: one UDP DNS packet and one TCP packet.
"""

import socket
import struct
import sys

MAGIC = b"\xd4\xc3\xb2\xa1"  # little-endian

def build_global_header():
    # magic(I), major(H), minor(H), thiszone(I), sigfigs(I), snaplen(I), network(I)
    return struct.pack("<IHHIIII",
        0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)

def build_ethernet(src_mac, dst_mac, eth_type):
    return bytes.fromhex(dst_mac.replace(":", "")) + bytes.fromhex(src_mac.replace(":", "")) + struct.pack("!H", eth_type)

def build_ipv4(src_ip, dst_ip, protocol, payload):
    src = socket.inet_aton(src_ip)
    dst = socket.inet_aton(dst_ip)
    ihl = 5
    version = 4
    version_ihl = (version << 4) | ihl
    total_len = 20 + len(payload)
    # Build header without checksum first
    header = struct.pack("!BBHHHBBH4s4s",
        version_ihl, 0, total_len, 0, 0, 64, protocol, 0, src, dst)
    return header + payload

def build_udp(src_port, dst_port, payload):
    length = 8 + len(payload)
    return struct.pack("!HHHH", src_port, dst_port, length, 0) + payload

def build_tcp(src_port, dst_port, flags=0x02):
    return struct.pack("!HHIIHHHH", src_port, dst_port, 0, 0, 0x5002 | flags, 0, 0, 0)  # simplified

def main():
    path = sys.argv[1] if len(sys.argv) > 1 else "sample.pcap"
    packets = []

    # Packet 1: DNS-ish UDP 192.168.1.10:12345 -> 8.8.8.8:53
    eth = build_ethernet("aa:bb:cc:dd:ee:01", "ff:ee:dd:cc:bb:aa", 0x0800)
    udp_payload = b"\x00\x01\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x03www\x07example\x03com\x00\x00\x01\x00\x01"
    ip = build_ipv4("192.168.1.10", "8.8.8.8", 17, build_udp(12345, 53, udp_payload))
    packets.append(eth + ip)

    # Packet 2: TCP 10.0.0.5:4433 -> 203.0.113.89:443 (known-bad)
    tcp_payload = b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"
    eth2 = build_ethernet("aa:bb:cc:dd:ee:02", "11:22:33:44:55:66", 0x0800)
    ip2 = build_ipv4("10.0.0.5", "203.0.113.89", 6, build_tcp(4433, 443))
    packets.append(eth2 + ip2)

    with open(path, "wb") as f:
        f.write(build_global_header())
        for pkt in packets:
            ts_sec, ts_usec = 1798000000, 0
            f.write(struct.pack("<IIII", ts_sec, ts_usec, len(pkt), len(pkt)))
            f.write(pkt)

    print(f"Wrote {path} with {len(packets)} packets")

if __name__ == "__main__":
    main()
