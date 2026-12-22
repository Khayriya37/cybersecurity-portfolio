# 3️⃣ Network Forensics

Educational network forensics tool that parses a synthetic PCAP, reconstructs a conversation timeline, carves embedded files, hashes extracted evidence, and flags connections to known-bad IPs.

## What it does
- Parses a synthetic PCAP (Ethernet/IPv4, TCP/UDP)
- Builds a chronological packet timeline
- Extracts payloads (file carving from packet data)
- Computes SHA-256 hashes of carved evidence (chain-of-custody practice)
- Flags traffic to known-bad IPs

## Run it

```bash
# 1. Generate the synthetic PCAP
python generate_sample.py

# 2. Analyze the capture
python pcap_forensics.py sample_capture.pcap
```

## Sample output
```
Network Forensic Analysis — sample_capture.pcap
Total packets: 6
File SHA-256: ...

Timeline:
  [0.000] 192.168.1.10:12345 -> 8.8.8.8:53  UDP  DNS query
  [0.005] 10.0.0.5:4433   -> 203.0.113.89:443 TCP  KNOWN-BAD
  ...

Carved evidence: 2 files extracted to carved/
  carved_payload_0.bin  SHA-256: ...
  carved_payload_1.bin  SHA-256: ...

Flagged connections: 1 (to known-bad IPs)
```

## Forensic concepts demonstrated
- PCAP file format parsing
- Network timeline reconstruction
- Evidence carving and cryptographic hashing
- Indicator-of-compromise (IoC) flagging

## ⚠️ Authorization
Only analyze captures you own or have explicit written authorization to inspect.
