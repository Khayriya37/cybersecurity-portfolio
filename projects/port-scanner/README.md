# 🔍 Educational TCP Port Scanner

A simple Python TCP port scanner that checks which ports are open on a target host and attempts to grab service banners. Built as a learning project to understand TCP handshakes, socket programming, and basic network reconnaissance.

## ⚠️ Authorization Required

Only run this against hosts you own or have **explicit written permission** to test. Unauthorized port scanning may violate laws and acceptable-use policies.

## Features

- Scans a single host across a custom port range
- Attempts banner grabbing on open ports
- Reports open/closed/filtered ports
- Timeout handling for unresponsive hosts

## Usage

```bash
# Scan common ports on localhost
python port_scanner.py 127.0.0.1 1 1024

# Scan a specific port range
python port_scanner.py 192.168.1.10 20 100
```

## What I Learned

- TCP three-way handshake and socket programming in Python
- How firewalls and filtered ports behave during scanning
- Service banner grabbing and why it reveals version information
- The importance of scanning only authorized targets

## Files

- `port_scanner.py` — main scanner script
- `README.md` — this file
