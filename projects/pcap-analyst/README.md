# 📦 PCAP Traffic Analyst

A zero-dependency PCAP parser that summarizes captured network traffic — protocols, top talkers, DNS queries, and connections to known-bad IPs.

## What it does
- Parses `.pcap` files (Ethernet/IPv4, TCP/UDP/ICMP)
- Counts packets by protocol
- Lists top source IPs (flags known-bad IPs ⚠)
- Shows DNS queries (port 53)
- Flags connections to a sample known-bad IP list

## Usage

```bash
# Generate a sample capture for testing
python generate_sample_pcap.py

# Analyze it
python pcap_analyst.py sample.pcap
```

## Sample output
```
PCAP Traffic Analyst — sample.pcap
Total packets: 2
---------------------------------------------
Protocols:
  UDP            1
  TCP            1
---------------------------------------------
Top talkers (source IP):
  192.168.1.10     1
  10.0.0.5         1  ⚠ KNOWN-BAD
---------------------------------------------
DNS queries (port 53): 1
  192.168.1.10 -> 8.8.8.8
---------------------------------------------
Flagged connections (known-bad IPs): 1
  10.0.0.5 -> 203.0.113.89 (TCP)
```

## ⚠️ Authorization
Only analyze captures you own or have explicit permission to inspect.

## What I learned
- PCAP file format and Ethernet/IP/TCP/UDP headers
- Binary parsing with Python `struct` and `socket`
- Network traffic analysis and threat-flagging concepts
