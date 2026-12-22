#!/usr/bin/env python3
"""
File Carver
-----------
Educational tool that scans a raw disk image for file signatures and
carves out embedded files (JPG, PNG, PDF, ZIP).

Only carve images you own or have explicit written authorization to examine.
"""

import sys
import os
import hashlib

SIGNATURES = {
    b"\xff\xd8\xff": ("jpg", None),  # footer detected separately
    b"\x89PNG\r\n\x1a\n": ("png", b"IEND\xaeB`\x82"),
    b"%PDF": ("pdf", b"%%EOF"),
    b"PK\x03\x04": ("zip", None),  # fixed size estimate
}

MAX_CARVE_SIZE = 5 * 1024 * 1024  # 5 MB safety cap


def sha256_bytes(data):
    return hashlib.sha256(data).hexdigest()


def carve(data, out_dir):
    os.makedirs(out_dir, exist_ok=True)
    carved = []
    pos = 0
    data_len = len(data)

    while pos < data_len:
        matched = False
        for sig, (ext, footer) in SIGNATURES.items():
            if data[pos:pos + len(sig)] == sig:
                start = pos
                # Find end
                if footer:
                    idx = data.find(footer, pos + len(sig))
                    if idx != -1:
                        end = idx + len(footer)
                    else:
                        end = min(pos + MAX_CARVE_SIZE, data_len)
                else:
                    # ZIP: no footer in this synthetic sample; estimate 512 bytes
                    end = min(pos + 512, data_len)

                chunk = data[start:end]
                fname = f"file_0x{start:08x}.{ext}"
                fpath = os.path.join(out_dir, fname)
                with open(fpath, "wb") as f:
                    f.write(chunk)
                print(f"[CARVED] {fpath}  SHA-256: {sha256_bytes(chunk)}")
                carved.append(fpath)
                pos = end
                matched = True
                break
        if not matched:
            pos += 1

    return carved


def main():
    if len(sys.argv) < 2:
        print(f"Usage: {sys.argv[0]} <disk_image.img> [--output carved/]")
        sys.exit(1)

    image_path = sys.argv[1]
    out_dir = "carved"
    if len(sys.argv) >= 4 and sys.argv[2] == "--output":
        out_dir = sys.argv[3]

    try:
        with open(image_path, "rb") as f:
            data = f.read()
    except FileNotFoundError:
        print(f"Error: {image_path} not found")
        sys.exit(1)

    print(f"File Carving Analysis — {image_path}")
    print(f"Image SHA-256: {hashlib.sha256(data).hexdigest()}")
    print("-" * 55)

    carved = carve(data, out_dir)
    print("-" * 55)
    print(f"Total carved: {len(carved)} file(s) in ./{out_dir}/")


if __name__ == "__main__":
    main()
