# 2️⃣ Memory Forensics

Educational memory forensics tool that scans a synthetic memory dump for running processes, network connections, and suspicious artifacts.

## What it does
- Scans a raw memory dump for ASCII strings
- Extracts process listings (PID, PPID, name)
- Extracts network connections (local/remote IP:port)
- Flags suspicious artifacts (e.g., svchost running from %TEMP%)

## Run it

```bash
# 1. Generate the synthetic memory dump
python generate_sample.py

# 2. Analyze the memory dump
python memory_analyzer.py sample_memory.bin
```

## Sample output
```
Memory Forensic Analysis — sample_memory.bin
Size: 1048576 bytes

Running Processes:
  PID=1234 PPID=567  explorer.exe
  PID=5678 PPID=1234 cmd.exe
  PID=9101 PPID=567  svchost.exe   <-- SUSPICIOUS (running from %TEMP%)

Network Connections:
  TCP 192.168.1.10:49152 -> 203.0.113.89:443   <-- KNOWN-BAD IP
  TCP 192.168.1.10:49153 -> 198.51.100.23:22   <-- KNOWN-BAD IP

Suspicious Artifacts: 3
```

## Forensic concepts demonstrated
- Volatility-style memory artifact extraction
- String scanning in raw memory
- Process and network connection reconstruction
- Indicator of compromise (IoC) flagging

## ⚠️ Authorization
Only analyze memory dumps you own or have explicit written authorization to examine.
