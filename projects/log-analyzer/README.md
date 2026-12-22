# 📊 Log Analyzer

A Python script that parses authentication logs (e.g., `/var/log/auth.log` or Windows Security events exported to text) and flags suspicious patterns such as repeated failed SSH logins from a single IP — a common sign of brute-force activity.

## ⚠️ Authorization Required

Only analyze logs from systems you administer or have permission to review.

## Features

- Reads a log file line by line
- Counts failed authentication attempts by source IP
- Flags IPs exceeding a configurable threshold
- Outputs a simple summary table

## Usage

```bash
python log_analyzer.py auth.log --threshold 5
```

## What I Learned

- Log parsing and pattern matching with regex
- Brute-force detection concepts
- Working with text files in Python
