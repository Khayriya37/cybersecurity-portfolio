#!/usr/bin/env python3
"""
Generates a synthetic raw disk image with embedded file signatures for file_carver.py.
Educational use only — contains no real evidence.
"""

import os

JPG_HEADER = b"\xff\xd8\xff\xe0"
JPG_FOOTER = b"\xff\xd9"
PNG_HEADER = b"\x89PNG\r\n\x1a\n"
PNG_FOOTER = b"IEND\xaeB`\x82"
PDF_HEADER = b"%PDF-1.4"
PDF_FOOTER = b"%%EOF"
ZIP_HEADER = b"PK\x03\x04"


def build_image():
    """Build a disk image with files embedded at known offsets plus junk."""
    parts = []

    # Junk before first file
    parts.append(b"\x00" * 0xA00)

    # JPG file at 0xA00
    parts.append(JPG_HEADER + b"\x00" * 100 + JPG_FOOTER)
    parts.append(b"\x00" * 0x500)  # gap

    # PDF file at ~0x1000
    parts.append(PDF_HEADER + b"\x00" * 200 + PDF_FOOTER)
    parts.append(b"\x00" * 0x400)  # gap

    # PNG file at ~0x2000
    parts.append(PNG_HEADER + b"\x00" * 150 + PNG_FOOTER)
    parts.append(b"\x00" * 0x300)  # gap

    # ZIP file at ~0x3000 (no footer, fixed estimate)
    parts.append(ZIP_HEADER + b"\x00" * 120)

    return b"".join(parts)


def main():
    path = os.path.join(os.path.dirname(__file__), "sample_carve.img")
    img = build_image()
    with open(path, "wb") as f:
        f.write(img)
    print(f"Wrote {path} ({len(img)} bytes)")


if __name__ == "__main__":
    main()
