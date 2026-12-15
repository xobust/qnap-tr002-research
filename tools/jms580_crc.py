#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Verify (or recompute) the CRC fields of a JMS580 updater-format image (0x10400 bytes + optional settings block).

CRC convention as documented by atem32/JMicron-JMS580-JMB575-PH8057-Firmware (docs/firmware-layout.md):
reverse the bytes of every 32-bit word, zlib.crc32, complement, bit-reverse the 32-bit result; stored big-endian.

  field              range                                   stored at
  header             [0x000:0x1FC]                           0x1FC
  metadata           [0x000:0x200] + [0x200:0x3FC]           0x3FC   (reads back as 0 from the chip)
  code (trailer A)   [0x400:0x103F8]                         0x103F8
  full (trailer B)   [0x000:0x200] + [0x400:0x103FC]         0x103FC, mirrored at 0x20C

Verified against QNAP TR-002 1.3.0 (v186.01.01.00), TR-002B (v186.02.00.02) and both banks read from a TR-002.

Usage: jms580_crc.py IMAGE            # verify
       jms580_crc.py IMAGE --fix OUT  # write a copy with all CRC fields recomputed (code first, then the rest)
"""
import argparse
import struct
import sys
import zlib


def jcrc(data):
    if len(data) % 4:
        raise ValueError("CRC input must be 4-byte aligned")
    swapped = b"".join(data[i:i + 4][::-1] for i in range(0, len(data), 4))
    c = (~zlib.crc32(swapped)) & 0xFFFFFFFF
    return int(f"{c:032b}"[::-1], 2)


FIELDS = [  # name, range function, offset; order matters for --fix (full covers header bytes incl. 0x1FC)
    ("code", lambda b: b[0x400:0x103F8], 0x103F8),
    ("header", lambda b: b[0:0x1FC], 0x1FC),
    ("full", lambda b: b[0:0x200] + b[0x400:0x103FC], 0x103FC),
    ("metadata", lambda b: b[0:0x200] + b[0x200:0x3FC], 0x3FC),
]


def check(img):
    ok = True
    for name, rng, off in FIELDS:
        calc, stored = jcrc(rng(img)), struct.unpack(">I", img[off:off + 4])[0]
        status = "OK" if calc == stored else ("zero (as read back from chip)" if name == "metadata" and stored == 0 else "MISMATCH")
        ok &= status != "MISMATCH"
        print(f"  {name:<9} @{off:#07x}: stored {stored:08x} calc {calc:08x}  {status}")
    mirror = img[0x20C:0x210] == img[0x103FC:0x10400]
    print(f"  mirror    @0x0020c: {'== full' if mirror else 'MISMATCH'}")
    return ok and mirror


def fix(img):
    b = bytearray(img)
    for _ in range(2):  # header/full/mirror/metadata depend on each other through 0x1FC and 0x20C; two passes settle it
        for name, rng, off in FIELDS:
            b[off:off + 4] = struct.pack(">I", jcrc(bytes(rng(b))))
            if name == "full":
                b[0x20C:0x210] = b[0x103FC:0x10400]
    return bytes(b)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("image")
    ap.add_argument("--fix", metavar="OUT")
    a = ap.parse_args()
    img = open(a.image, "rb").read()
    if len(img) < 0x10400:
        sys.exit("image shorter than 0x10400 bytes")
    if a.fix:
        out = fix(img[:0x10400]) + img[0x10400:]
        open(a.fix, "wb").write(out)
        print(f"wrote {a.fix}")
        img = out
    sys.exit(0 if check(img) else 1)


if __name__ == "__main__":
    main()
