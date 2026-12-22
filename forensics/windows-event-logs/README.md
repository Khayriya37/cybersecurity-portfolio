# 4️⃣ Windows Event Log Forensics

Educational tool that parses synthetic Windows Security/System event logs, reconstructs an attack timeline, and detects brute-force patterns.

## What it does
- Parses synthetic EVTX-style text logs (Security and System channels)
- Extracts logon events (4624/4625), process creation (4688), and service installation
- Builds a chronological timeline of user activity
- Detects failed-login brute-force by source IP and targeted usernames
- Outputs a forensic summary report

## Run it

```bash
# 1. Generate the synthetic event logs
python generate_sample.py

# 2. Analyze the logs
python event_log_analyzer.py sample_security.log --threshold 5
```

## Sample output
```
Windows Event Log Forensic Analysis
File: sample_security.log | Events: 14

Timeline:
  [08:00:01] 4624  Successful logon      User: administrator   Source: 198.51.100.23
  [08:00:02] 4625  Failed logon          User: admin           Source: 198.51.100.23
  ...

Failed logins by source IP:
  198.51.100.23: 7 attempts  <-- BRUTE-FORCE (threshold: 5)
  203.0.113.89: 3 attempts

Top targeted usernames:
  admin: 5
  root: 2
```

## Forensic concepts demonstrated
- Windows Event Log parsing (EVTX-style)
- Logon/logoff event reconstruction
- Brute-force detection from authentication logs
- Forensic timeline building

## ⚠️ Authorization
Only analyze logs from systems you administer or have explicit permission to review.
