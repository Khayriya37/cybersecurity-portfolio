#!/usr/bin/env python3
"""
Generates a minimal synthetic PCAP for pcap_forensics.py.
Educational use only — contains no real evidence.
"""

import socket
import struct
import os

MAGIC = b"\xd4\xc3\xb2\xa1"


def build_global_header():
    return struct.pack("<IHHIIII",
        0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)


def build_ethernet(src_mac, dst_mac, eth_type):
    return bytes.fromhex(dst_mac.replace(":", "")) + bytes.fromhex(src_mac.replace(":", "")) + struct.pack("!H", eth_type)


def build_ipv4(src_ip, dst_ip, protocol, payload):
    src = socket.inet_aton(src_ip)
    dst = socket.inet_aton(dst_ip)
    version_ihl = (4 << 4) | 5
    total_len = 20 + len(payload)
    header = struct.pack("!BBHHHBBH4s4s",
        version_ihl, 0, total_len, 0, 0, 64, protocol, 0, src, dst)
    return header + payload


def build_udp(src_port, dst_port, payload):
    length = 8 + len(payload)
    return struct.pack("!HHHH", src_port, dst_port, length, 0) + payload


def build_tcp(src_port, dst_port, flags=0x02):
    return struct.pack("!HHIIHHHH", src_port, dst_port, 0, 0, 0x5000 | flags, 0, 0, 0)


def main():
    path = os.path.join(os.path.dirname(__file__), "sample_capture.pcap")
    packets = []

    # Packet 1: DNS UDP 192.168.1.10:12345 -> 8.8.8.8:53
    dns_payload = b"\x00\x01\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x03www\x07example\x03com\x00\x00\x01\x00\x01"
    eth1 = build_ethernet("aa:bb:cc:dd:ee:01", "ff:ee:dd:cc:bb:aa", 0x0800)
    ip1 = build_ipv4("192.168.1.10", "8.8.8.8", 17, build_udp(12345, 53, dns_payload))
    packets.append(eth1 + ip1)

    # Packet 2: TCP SYN to known-bad IP 203.0.113.89:443
    tcp_payload = b"GET / HTTP/1.1\r\nHost: evil.example\r\n\r\n"
    eth2 = build_ethernet("aa:bb:cc:dd:ee:02", "11:22:33:44:55:66", 0x0800)
    ip2 = build_ipv4("10.0.0.5", "203.0.113.89", 6, build_tcp(4433, 443, 0x02))
    packets.append(eth2 + ip2)

    # Packet 3: TCP SYN-ACK from known-bad IP back
    eth3 = build_ethernet("11:22:33:44:55:66", "aa:bb:cc:dd:ee:02", 0x0800)
    ip3 = build_ipv4("203.0.113.89", "10.0.0.5", 6, build_tcp(443, 4433, 0x12))
    packets.append(eth3 + ip3)

    # Packet 4: DNS UDP 192.168.1.10:12346 -> 8.8.8.8:53
    dns2 = b"\x00\x02\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x06google\x03com\x00\x00\x01\x00\x01"
    eth4 = build_ethernet("aa:bb:cc:dd:ee:01", "ff:ee:dd:cc:bb:aa", 0x0800)
    ip4 = build_ipv4("192.168.1.10", "8.8.8.8", 17, build_udp(12346, 53, dns2))
    packets.append(eth4 + ip4)

    # Packet 5: TCP to another known-bad IP 198.51.100.23:22
    eth5 = build_ethernet("aa:bb:cc:dd:ee:02", "11:22:33:44:55:66", 0x0800)
    ip5 = build_ipv4("10.0.0.5", "198.51.100.23", 6, build_tcp(4434, 22, 0x02))
    packets.append(eth5 + ip5)

    with open(path, "wb") as f:
        f.write(build_global_header())
        ts_sec = 1798000000
        for pkt in packets:
            f.write(struct.pack("<IIII", ts_sec, 0, len(pkt), len(pkt)))
            f.write(pkt)
            ts_sec += 5

    print(f"Wrote {path} with {len(packets)} packets")


if __name__ == "__main__":
    main()
