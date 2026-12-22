# 📊 Simple SIEM Dashboard

Generates an HTML security report from `auth.log`-style authentication logs — a mini SIEM in one Python script.

## What it does
- Counts failed logins by source IP
- Flags IPs above a threshold as possible brute-force (🚨)
- Lists top targeted usernames
- Compares failed vs successful logins

## Usage

```bash
python siem_dashboard.py sample_auth.log --output siem_report.html --threshold 5
```

Open `siem_report.html` in your browser to view the report.

## Sample output
```
Report written to siem_report.html
Unique failing IPs: 3
2 IP(s) at/above threshold (5): 198.51.100.23, 203.0.113.89
```

## ⚠️ Authorization
Only analyze logs from systems you administer or have explicit permission to review.

## What I learned
- Log parsing with regex and `collections.Counter`
- Brute-force detection concepts
- Turning raw logs into a readable security report
