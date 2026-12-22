#!/usr/bin/env python3
"""
Disk Image Analyzer
-------------------
Educational disk forensics tool. Parses a synthetic raw disk image,
lists active/deleted directory entries, and recovers deleted files.

Only analyze images you own or have explicit written authorization to examine.
"""

import struct
import sys
import os
import hashlib

MAGIC = b"DEVFS1"
SECTOR_SIZE = 512
DIR_OFFSET = 512
DATA_OFFSET = 2048
DIR_ENTRY_SIZE = 32


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(8192), b""):
            h.update(chunk)
    return h.hexdigest()


def analyze(image_path):
    with open(image_path, "rb") as f:
        img = f.read()

    # Boot sector
    magic = img[0:6]
    if magic != MAGIC:
        print(f"Error: unknown filesystem magic {magic!r}")
        return

    total_sectors = struct.unpack_from("<I", img, 6)[0]
    print(f"Disk Image Forensic Analysis — {image_path}")
    print(f"Magic: {magic.decode()} | Total sectors: {total_sectors}")
    print(f"Image SHA-256: {sha256_file(image_path)}")
    print("-" * 55)

    # Directory entries
    print("\nDirectory Entries:")
    print(f"{'STATUS':<9} {'NAME':<16} {'START':<7} {'SIZE':<6}")
    print("-" * 55)

    entries = []
    for i in range((DATA_OFFSET - DIR_OFFSET) // DIR_ENTRY_SIZE):
        off = DIR_OFFSET + i * DIR_ENTRY_SIZE
        status = img[off]
        name = img[off + 1:off + 17].split(b"\x00")[0].decode(errors="ignore")
        start = struct.unpack_from("<I", img, off + 17)[0]
        size = struct.unpack_from("<I", img, off + 21)[0]
        # Skip all-zero / empty directory slots
        if status == 0x00 and name == "" and start == 0 and size == 0:
            continue
        status_str = "ACTIVE" if status == 0x01 else "DELETED"
        entries.append((status, name, start, size))
        marker = " *" if status == 0x00 else ""
        print(f"[{status_str:<7}] {name:<16} {start:<7} {size:<6}{marker}")

    # Recover deleted files
    print("\nDeleted File Recovery:")
    recovered = 0
    out_dir = os.path.join(os.path.dirname(image_path), "recovered")
    os.makedirs(out_dir, exist_ok=True)

    for status, name, start, size in entries:
        if status == 0x00:
            if size == 0:
                continue  # skip zero-size deleted slots
            start_byte = DATA_OFFSET + start * SECTOR_SIZE
            content = img[start_byte:start_byte + size]
            out_path = os.path.join(out_dir, f"recovered_{name}")
            with open(out_path, "wb") as f:
                f.write(content)
            print(f"[RECOVERED] {name} -> {out_path}")
            print(f"             SHA-256: {hashlib.sha256(content).hexdigest()}")
            recovered += 1

    if recovered == 0:
        print("No deleted files found.")
    print("-" * 55)


def main():
    if len(sys.argv) != 2:
        print(f"Usage: {sys.argv[0]} <disk_image.img>")
        sys.exit(1)
    analyze(sys.argv[1])


if __name__ == "__main__":
    main()
