# 5️⃣ File Carver

Educational file-carving tool that scans a raw disk image for file headers/signatures and extracts carved files (JPG, PNG, PDF, ZIP).

## What it does
- Scans a raw disk image byte-by-byte for known file signatures
- Carves out files using header + estimated size / footer detection
- Writes carved files to an output directory
- Computes SHA-256 hashes of each carved file for evidence integrity

## Supported file types
| Extension | Magic bytes | Notes |
|-----------|-------------|-------|
| JPG/JPEG | `\xff\xd8\xff` | Ends at `\xff\xd9` |
| PNG | `\x89PNG\r\n\x1a\n` | Ends at `IEND` chunk |
| PDF | `%PDF` | Ends at `%%EOF` |
| ZIP | `PK\x03\x04` | Fixed-size estimate |

## Run it

```bash
# 1. Generate the synthetic disk image with embedded files
python generate_sample.py

# 2. Carve files from the image
python file_carver.py sample_carve.img --output carved/
```

## Sample output
```
File Carving Analysis — sample_carve.img
Image SHA-256: ...

[CARVED] carved/file_0x00000a00.jpg  SHA-256: ...
[CARVED] carved/file_0x00002000.pdf  SHA-256: ...
[CARVED] carved/file_0x00004000.png  SHA-256: ...

Total carved: 3 file(s)
```

## Forensic concepts demonstrated
- File signature (magic byte) carving
- Header/footer-based file recovery
- Evidence hashing (SHA-256)
- Slack space / unallocated area recovery concepts

## ⚠️ Authorization
Only carve files from disk images you own or have explicit written authorization to examine.
