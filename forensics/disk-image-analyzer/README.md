# 1️⃣ Disk Image Analyzer

Educational disk forensics tool that parses a synthetic raw disk image, lists active and deleted directory entries, and recovers "deleted" file content.

## What it does
- Parses a custom synthetic filesystem (boot sector + directory table + data sectors)
- Lists active and deleted files with metadata (name, size, start sector)
- Recovers content from deleted directory entries
- Computes SHA-256 hashes of recovered files (evidence hashing practice)

## Run it

```bash
# 1. Generate the synthetic disk image
python generate_sample.py

# 2. Analyze the disk image
python disk_analyzer.py sample_disk.img
```

## Sample output
```
Disk Image Forensic Analysis — sample_disk.img
Magic: DEVFS1 | Total sectors: 8

Directory Entries:
[ACTIVE]  README.TXT    start=0 size=100
[ACTIVE]  EVIDENCE.JPG  start=2 size=512
[ACTIVE]  FLAG.TXT      start=3 size=50
[DELETED] SECRET.DOC    start=1 size=200  <-- RECOVERABLE

Recovering deleted file: SECRET.DOC ...
Recovered 200 bytes to recovered_SECRET.DOC
SHA-256: a1b2c3d4...
```

## Forensic concepts demonstrated
- Filesystem structures (boot sector, directory entries, data area)
- Deleted file recovery (entries remain until overwritten)
- Evidence hashing for integrity
- Read-only analysis (original image never modified)

## ⚠️ Authorization
Only analyze disk images you own or have explicit written authorization to examine. Maintain chain of custody.
