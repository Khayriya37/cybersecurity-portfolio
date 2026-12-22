#!/usr/bin/env python3
"""
Generates a synthetic raw disk image for disk-image-analyzer.py.
Educational use only — contains no real evidence.

Image layout (4096 bytes, 8 sectors of 512):
  Offset 0-511      : Boot sector (magic + sector count)
  Offset 512-2047   : Directory table (48 slots x 32 bytes)
  Offset 2048-4095  : Data area (4 sectors)
"""

import struct
import os

MAGIC = b"DEVFS1"
SECTOR_SIZE = 512
TOTAL_SECTORS = 8
DIR_OFFSET = 512
DATA_OFFSET = 2048
DIR_ENTRY_SIZE = 32
DIR_SLOTS = (DATA_OFFSET - DIR_OFFSET) // DIR_ENTRY_SIZE  # 48

# File records: (status, filename, start_sector, size, content)
# status: 0x01 = active, 0x00 = deleted
FILES = [
    (0x01, b"README.TXT",   0, 100, b"This is a readme file on the synthetic disk.\n"),
    (0x00, b"SECRET.DOC",   1, 200, b"CONFIDENTIAL: Deleted document content recovered by forensics tool.\n"),
    (0x01, b"EVIDENCE.JPG", 2, 512, b"\xff\xd8\xff\xe0 JFIF synthetic image data\n" + b"\x00" * 500),
    (0x01, b"FLAG.TXT",     3, 50,  b"FLAG{forensics_practice_complete}\n"),
]


def build_image():
    # Boot sector
    boot = bytearray(SECTOR_SIZE)
    boot[0:6] = MAGIC
    struct.pack_into("<I", boot, 6, TOTAL_SECTORS)

    # Directory table (48 slots, zero-initialized)
    directory = bytearray(DIR_SLOTS * DIR_ENTRY_SIZE)
    for i, (status, name, start, size, _) in enumerate(FILES):
        off = i * DIR_ENTRY_SIZE
        directory[off] = status
        directory[off + 1:off + 17] = name.ljust(16, b"\x00")
        struct.pack_into("<I", directory, off + 17, start)
        struct.pack_into("<I", directory, off + 21, size)

    # Data area
    data = bytearray(SECTOR_SIZE * (TOTAL_SECTORS - 4))  # 4 sectors
    for _, _, start, size, content in FILES:
        sector_off = start * SECTOR_SIZE
        data[sector_off:sector_off + len(content)] = content

    image = bytes(boot) + bytes(directory) + bytes(data)
    return image


def main():
    path = os.path.join(os.path.dirname(__file__), "sample_disk.img")
    img = build_image()
    with open(path, "wb") as f:
        f.write(img)
    print(f"Wrote {path} ({len(img)} bytes)")


if __name__ == "__main__":
    main()
