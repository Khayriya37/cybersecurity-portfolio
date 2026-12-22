#!/usr/bin/env python3
"""
Educational TCP port scanner with optional banner grabbing.

Only use against systems you own or have explicit written permission to test.
"""

import socket
import sys
from concurrent.futures import ThreadPoolExecutor, as_completed


COMMON_PORTS = {
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    25: "SMTP",
    53: "DNS",
    80: "HTTP",
    110: "POP3",
    143: "IMAP",
    443: "HTTPS",
    3306: "MySQL",
    3389: "RDP",
    5432: "PostgreSQL",
    8080: "HTTP-Proxy",
}


def grab_banner(host: str, port: int, timeout: float = 1.0) -> str:
    """Attempt to grab a service banner from an open port."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(timeout)
            s.connect((host, port))
            s.send(b"\r\n")
            banner = s.recv(1024).decode(errors="ignore").strip()
            return banner if banner else "No banner returned"
    except Exception:
        return "Banner grab failed"


def scan_port(host: str, port: int, timeout: float = 1.0) -> tuple:
    """Return (port, is_open, service_name, banner)."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(timeout)
            result = s.connect_ex((host, port))
            if result == 0:
                service = COMMON_PORTS.get(port, "unknown")
                banner = grab_banner(host, port, timeout=0.5)
                return port, True, service, banner
            return port, False, service, ""
    except Exception:
        return port, False, "unknown", ""


def main() -> None:
    if len(sys.argv) != 4:
        print(f"Usage: {sys.argv[0]} <host> <start_port> <end_port>")
        print("Example: python port_scanner.py 127.0.0.1 1 1024")
        sys.exit(1)

    host = sys.argv[1]
    try:
        start_port = int(sys.argv[2])
        end_port = int(sys.argv[3])
    except ValueError:
        print("Error: start_port and end_port must be integers.")
        sys.exit(1)

    if not (1 <= start_port <= 65535 and 1 <= end_port <= 65535):
        print("Error: ports must be between 1 and 65535.")
        sys.exit(1)
    if start_port > end_port:
        print("Error: start_port must be <= end_port.")
        sys.exit(1)

    print(f"Scanning {host}: ports {start_port}-{end_port}\n")
    print(f"{'PORT':<7} {'STATE':<9} {'SERVICE':<12} BANNER")
    print("-" * 60)

    open_ports = []

    with ThreadPoolExecutor(max_workers=100) as executor:
        futures = {
            executor.submit(scan_port, host, p): p for p in range(start_port, end_port + 1)
        }
        for future in as_completed(futures):
            port, is_open, service, banner = future.result()
            if is_open:
                open_ports.append((port, service, banner))
                state = "OPEN"
                print(f"{port:<7} {state:<9} {service:<12} {banner[:60]}")

    open_ports.sort()
    print("-" * 60)
    print(f"Scan complete. {len(open_ports)} open port(s) found on {host}.")


if __name__ == "__main__":
    main()
