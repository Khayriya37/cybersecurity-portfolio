# 6️⃣ Mobile Forensics (Simulated)

Educational mobile forensics tool that parses synthetic phone backup SQLite databases (SMS, call logs, contacts) and extracts communication artifacts.

## What it does
- Opens synthetic SQLite databases from a simulated mobile backup
- Extracts SMS messages (sender, body, timestamp)
- Extracts call logs (number, type, duration, timestamp)
- Extracts contacts (name, phone number)
- Outputs a timeline of communication activity

## Databases simulated
| Database | Tables | Content |
|----------|--------|---------|
| `sms.db` | `sms` | Incoming/outgoing text messages |
| `call_log.db` | `calls` | Missed, incoming, outgoing calls |
| `contacts.db` | `contacts` | Saved names and numbers |

## Run it

```bash
# 1. Generate the synthetic mobile backup databases
python generate_sample.py

# 2. Analyze the backup
python mobile_forensics.py ./backup/
```

## Sample output
```
Mobile Forensic Analysis — ./backup/
sms.db: 4 messages
call_log.db: 3 calls
contacts.db: 5 contacts

SMS Timeline:
  [14:30:01] +1-555-0100 -> Are you available for a call?
  [14:32:15] +1-555-0100 <- Yes, call me at 3pm.

Call Logs:
  [15:00:02] +1-555-0100  OUTGOING  184s
  [15:05:00] +1-555-0999  MISSED    0s

Contacts:
  Alice Smith: +1-555-0100
  ...
```

## Forensic concepts demonstrated
- SQLite database forensics
- Mobile artifact extraction (SMS, calls, contacts)
- Timestamp normalization and timeline building
- Communication pattern analysis

## ⚠️ Authorization
Only analyze mobile devices/backups you own or have explicit written authorization to examine.
