# 7️⃣ Chain of Custody & Evidence Tool

Educational tool for digital evidence handling: cryptographic hashing (SHA-256/MD5), chain-of-custody log generation, and a forensic report template.

## What it does
- Computes SHA-256 and MD5 hashes of evidence files (integrity verification)
- Generates a chain-of-custody CSV log (case number, evidence ID, examiner, timestamp, hash, action)
- Provides a forensic report template for documentation

## Run it

```bash
# Hash a single file
python evidence_hasher.py path/to/evidence.img

# Hash all files in a folder and log to custody CSV
python evidence_hasher.py ./evidence_folder/ --log custody_log.csv --case CASE-2026-001 --examiner "Your Name"
```

## Sample output
```
Evidence Hashing Tool
File: evidence.img
SHA-256: a1b2c3d4...
MD5:   e4f5g6h7...

Chain-of-custody entry appended to custody_log.csv
```

## custody_log.csv columns
| Column | Description |
|--------|-------------|
| timestamp | Date/time of action |
| case_number | Case identifier |
| evidence_id | Unique evidence item ID |
| file_path | Path to evidence file |
| sha256 | SHA-256 hash |
| md5 | MD5 hash |
| examiner | Person handling evidence |
| action | Collected / Transferred / Analyzed / Stored |

## Forensic concepts demonstrated
- Cryptographic hashing for evidence integrity
- Chain of custody documentation
- Forensic report structure
- Evidence handling best practices

## ⚠️ Authorization
Only collect/hash evidence from systems you own or have explicit written authorization to examine. Maintain chain of custody at all times.
