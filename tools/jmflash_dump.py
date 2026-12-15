#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Read-only dump of the QNAP TR-002's JMS580 SPI flash, using the same commands as QNAP's updater.

Protocol (from QNAPRaidMgr: fn_ReadBuffer580 / JM_ReadBuffer / GetChipInfo / _JM_GetNVRAM_356):
  chip info : CDB E0 F4 E7 00.. (12 bytes), 16 bytes in
  flash size: READ BUFFER (0x3C) mode 3, buffer 0, len 4 -> [0]=0x0A, [1:4]=capacity (big-endian)
  flash read: READ BUFFER mode 1, buffer 0, offset, len 0x400 chunks
  NVRAM read: CDB DF 10 len(3) 00 00 00 addr(3) FA (12 bytes) - updater reads 0x200 at 0x11000 (QNAP settings)
Retries on sense "not ready, becoming ready" are not implemented; a failed command aborts.

Usage: python3 jmflash_dump.py [disk] [-o OUTDIR] [--fw FW.bin]
Only data-in commands are sent. The QNAP app and its service must not be running.
"""
import argparse
import hashlib
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import jmsmart as jmicron  # noqa: E402

CHUNK = 0x400


def read_buffer(dev, mode, offset, length, buf_id=0):
    C = dev.C
    buf = (C.c_uint8 * length)()
    cdb = [0x3C, mode, buf_id, (offset >> 16) & 0xFF, (offset >> 8) & 0xFF, offset & 0xFF,
           (length >> 16) & 0xFF, (length >> 8) & 0xFF, length & 0xFF, 0]
    dev._cdb(cdb, buf, length, 1)
    return bytes(buf)


def vendor_in(dev, cdb, length):
    buf = (dev.C.c_uint8 * length)()
    dev._cdb(cdb, buf, length, 1)
    return bytes(buf)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("disk", nargs="?")
    ap.add_argument("-o", "--outdir", default="dumps")
    ap.add_argument("--buffer", type=int, default=0, choices=[0, 1],
                    help="READ BUFFER id (QNAP's reader supports 0 and 1; 1 may be the other firmware bank)")
    ap.add_argument("--fw", help="firmware .bin to compare with (first 0x10400 bytes and settings block)")
    a = ap.parse_args()
    disk = a.disk or (jmicron.enclosure_disks() or [None])[0]
    if not disk:
        sys.exit("no JMicron enclosure disk found")
    os.makedirs(a.outdir, exist_ok=True)
    stamp = time.strftime("%Y%m%d-%H%M%S")
    dev = jmicron.KextDev(disk, writable=False)
    try:
        info = vendor_in(dev, [0xE0, 0xF4, 0xE7] + [0] * 9, 16)
        print(f"chip info : {info.hex(' ')}  ascii={info[8:12]!r}  flag[6]={info[6]:#04x}"
              f"  running fw v{info[12]}.{info[13]:02x}.{info[14]:02x}.{info[15]:02x}")
        desc = read_buffer(dev, 3, 0, 4, a.buffer)
        cap = int.from_bytes(desc[1:4], "big")
        print(f"descriptor: {desc.hex(' ')}  -> capacity {cap:#x} ({cap} bytes)")
        if desc[0] != 0x0A or not cap:
            sys.exit("unexpected READ BUFFER descriptor; stopping")
        data = bytearray()
        for off in range(0, cap, CHUNK):
            data += read_buffer(dev, 1, off, min(CHUNK, cap - off), a.buffer)
        path = os.path.join(a.outdir, f"jms580-flash-buf{a.buffer}-{stamp}.bin")
        open(path, "wb").write(data)
        print(f"header ver: v{data[0x18]:x}{data[0x19]:02x}.{data[0x1a]:02x}.{data[0x1b]:02x}.{data[0x1c]:02x}")
        print(f"flash     : {len(data)} bytes -> {path}  sha256 {hashlib.sha256(data).hexdigest()[:16]}")
        nv = None
        try:
            nv = vendor_in(dev, [0xDF, 0x10, 0x00, 0x02, 0x00, 0, 0, 0, 0x01, 0x10, 0x00, 0xFA], 0x200)
            npath = os.path.join(a.outdir, f"jms580-nvram11000-{stamp}.bin")
            open(npath, "wb").write(nv)
            print(f"nvram     : 0x200 bytes at 0x11000 -> {npath}  UAS byte (0xE7) = {nv[0xE7]:#04x}")
        except jmicron.Fail as e:
            print(f"nvram     : read failed ({e})")
    finally:
        dev.close()

    if a.fw:
        fw = open(a.fw, "rb").read()
        n = min(len(data), 0x10400)
        diffs = [i for i in range(n) if not (0x200 <= i < 0x400) and data[i] != fw[i]]
        print(f"compare   : code area 0..{n:#x} vs {os.path.basename(a.fw)}: "
              f"{'identical' if not diffs else f'{len(diffs)} differing bytes, first at {diffs[0]:#x}'}"
              " (0x200-0x3FF skipped, as the updater does)")
        if nv is not None:
            sd = [i for i in range(0x200) if nv[i] != fw[0x10400 + i]]
            print(f"compare   : settings block: {'identical' if not sd else 'differs at ' + ', '.join(hex(i) for i in sd[:16])}")


if __name__ == "__main__":
    main()
