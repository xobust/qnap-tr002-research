#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
#
# Derived from smartmontools os-independent dev_jmb39x_raid.cpp
#   Copyright (C) 2019-22 Christian Franke
#   Based on JMraidcon (same protocol) by Werner Johansson
# Python port and macOS transports: Copyright (C) 2026 the qnap-tr002-research contributors
#
# This program is free software; you can redistribute it and/or modify it under
# the terms of the GNU General Public License as published by the Free Software
# Foundation; either version 2 of the License, or (at your option) any later version.
#
# This program is distributed in the hope that it will be useful, but WITHOUT ANY
# WARRANTY; without even the implied warranty of MERCHANTABILITY or FITNESS FOR A
# PARTICULAR PURPOSE. It WRITES TO A RAW DISK SECTOR (LBA 33); a bug, power loss or
# firmware quirk can corrupt data. See the GNU General Public License for details.
"""jmsmart - JMicron JMB39x/JMS56x RAID-bridge SMART access (QNAP TR-002 et al.) for macOS.

Python port of the protocol in smartmontools' dev_jmb39x_raid.cpp
(Copyright (C) 2019-22 Christian Franke, based on JMraidcon by Werner Johansson),
default variant 'jmb39x-q2' (QNAP TR-002).

Commands are XOR-scrambled, CRC-protected 512-byte sectors written to LBA 33 of
one enclosure disk; the controller answers in the same sector. Only read-type
ATA commands are sent (IDENTIFY, SMART READ VALUES/THRESHOLDS) and the original
sector is restored and verified afterwards. One session can query every bay.

Transports:
  KextDev - SCSI READ/WRITE(10) through the JMicron kext user client via QNAP's
            libjmUsbScsi (works while the disk is mounted, no root). The QNAP app
            and its service must not be running (exclusive access).
  RawDev  - /dev/rdiskN (root; EBUSY while a filesystem/ZFS holds the disk).

Quick use:
    import jmsmart
    res = jmsmart.read_smart("disk4", ports=[0, 1])   # any disk in the enclosure
    for port, drive in res["ports"].items():
        print(port, drive["model"], drive["attributes"])
"""
import fcntl
import json
import os
import signal
import struct
import sys
import time
import threading
import zlib

LBA = 33
SECTOR = 512
VERSION = 3  # jmb39x-q2: QNAP TR-002
BACKUP_DIR = os.path.expanduser("~/.cache/jmsmart")  # original LBA 33 kept here until restore is verified
DKIOCGETBLOCKSIZE = 0x40046418  # _IOR('d', 24, uint32_t)

# Held while LBA 33 may contain protocol data. A host process should acquire it
# before exiting (e.g. in a SIGTERM handler) so the sector is always restored.
SESSION_LOCK = threading.Lock()

XOR = bytes.fromhex(
    "08c1674404910d3d9c44db61ba63005c4878c4199fc88a1f8fa37f8308cf7a71"
    "89a41dcde7d232e127add4fa0e0399ebf7835050112d79be3cb4f1e38fd93b9f"
    "d9b0f3678790e05dfff9f06061551a2e8152af73ee25adc7016ece6b018d4974"
    "9c9eed7ee93bf3a28e45a0390fcd966b903ca7b45a6f72ba086b581f35422ac6"
    "4ff451a2a1486e89e9366dc83b12ec3aad892f37ab1ade632fef74eec7a951d1"
    "ae63ad921b7898f1b640bbfa2207f32295b746a3ca2b168540410ac5f361c7ad"
    "53fb1b65acc955ee73c102a029fe53158f1fad8d77de15ef6bf31bd84496e3aa"
    "5a2adc107b96da3c8bf23d38a481f32c5841f55473459d73c5fde82abec63050"
    "9e4f8fa029ed4ae92f3203ca13d85b7aae9d58e6887322900a436c415b17c41a"
    "275ef9ef639f57236c279770f5a85b7b5da90f37aeff8bb2c8cad9288e5bb246"
    "be804038e4eebb2cd282c1725a114f4b54e2b9f12496533d3381f1502e1a0471"
    "80f9bf66699c6f2244d069bbad93849874af6732b98f65f34b0ff485efb5baff"
    "e1da9e9e3296a919b84f43f7f64c1c0fced267b6e3e38d271e27984c73375cff"
    "ab16ca647d91c06dae60f01a4312e6f4d6e8bac29b2fe6ce07086a8d2862a731"
    "e93d4b9b5b191813d2a9c108ce62128c1264e343bbe3591c577fcdb9726547ab"
    "b8fe61c108c2ec258eb91c89df6dd2a736a710522a212daa9831d17735a83b40"
)
assert len(XOR) == SECTOR


def _crc_table():
    t = []
    for i in range(256):
        c = i << 24
        for _ in range(8):
            c = ((c << 1) ^ 0x04C11DB7) if c & 0x80000000 else (c << 1)
        t.append(c & 0xFFFFFFFF)
    return t


CRC_TABLE = _crc_table()


def jmb_xor(data):
    return bytes(a ^ b for a, b in zip(data, XOR))


def jmb_crc(data):
    crc = 0x52325032
    for i in range(SECTOR // 4 - 1):
        w = data[i * 4:i * 4 + 4]
        for b in (w[3], w[2], w[1], w[0]):  # be32 word, low byte first
            crc = CRC_TABLE[(b ^ (crc >> 24)) & 0xFF] ^ ((crc << 8) & 0xFFFFFFFF)
    return crc


def get_crc(data):
    return struct.unpack_from("<I", data, SECTOR - 4)[0]


def check_crc(data):
    return get_crc(data) == jmb_crc(data)


def with_crc(data, crc=None):
    data = bytearray(data)
    struct.pack_into("<I", data, SECTOR - 4, jmb_crc(data) if crc is None else crc)
    return bytes(data)


def wakeup_sector(i):
    code, crc = [(0x3C75A80B, 0x706D10D9), (0x0388E337, 0x6958511E),
                 (0x689705F3, 0xFE234B07), (0xE00C523A, 0x5BE57ADB)][i]
    d = bytearray(SECTOR)
    struct.pack_into("<II", d, 0, 0x197B0325, code)
    for j in range(16, SECTOR - 8):
        d[j] = j & 0xFF
    struct.pack_into("<I", d, SECTOR - 8, 0x10ECA1DB)
    return with_crc(d, crc)


def request_sector(version, cmd_id, cmd):
    assert 4 <= len(cmd) <= 24
    code = {0: 0x197B0322, 1: 0x197B0393, 3: 0x197B0393, 2: 0x197B0562}[version]
    d = bytearray(SECTOR)
    struct.pack_into("<II", d, 0, code, cmd_id)
    d[8:8 + len(cmd)] = cmd
    return with_crc(d)


def sector_type(data):
    if check_crc(data):
        return 1  # wakeup
    if check_crc(jmb_xor(data)):
        return 2  # protocol
    return 0


def selftest():
    """Same assertions as smartmontools' jmb_check_funcs()."""
    d = wakeup_sector(0)
    assert check_crc(d) and sector_type(d) == 1
    assert check_crc(wakeup_sector(1))
    d = wakeup_sector(2)
    assert check_crc(d)
    assert jmb_crc(jmb_xor(d)) == 0x053ED64B
    assert check_crc(wakeup_sector(3))
    cmd = bytes([1, 2, 3, 4, 5, 6, 7])
    assert get_crc(request_sector(0, 42, cmd)) == 0xB1F765D7
    assert get_crc(request_sector(1, 42, cmd)) == 0x388B2759
    assert get_crc(request_sector(3, 42, cmd)) == 0x388B2759
    d = request_sector(2, 42, cmd)
    assert get_crc(d) == 0xDE10952B and check_crc(d)
    assert sector_type(jmb_xor(d)) == 2


class Fail(Exception):
    pass


class RawDev:
    """/dev/rdiskN (needs root; fails with EBUSY while ZFS has the disk open)."""
    def __init__(self, disk, writable):
        self.name = f"/dev/r{disk}"
        self.fd = os.open(self.name, os.O_RDWR if writable else os.O_RDONLY)

    def block_size(self):
        bs = bytearray(4)
        fcntl.ioctl(self.fd, DKIOCGETBLOCKSIZE, bs)
        return struct.unpack("<I", bs)[0]

    def read(self, lba, n=1):
        d = os.pread(self.fd, n * SECTOR, lba * SECTOR)
        if len(d) != n * SECTOR:
            raise Fail("short read")
        return d

    def write(self, lba, data):
        if os.pwrite(self.fd, data, lba * SECTOR) != len(data):
            raise Fail("short write")

    def close(self):
        os.close(self.fd)


JMLIB = "/Applications/QNAP External RAID Manager.app/Contents/Frameworks/libjmUsbScsi.dylib"


class KextDev:
    """SCSI READ(10)/WRITE(10) through the JMicron kext user client (QNAP's libjmUsbScsi),
    the same path the QNAP app uses. Works while the pool is imported; no root needed.
    The QNAP GUI and its service must not be running (exclusive access)."""
    def __init__(self, disk, writable):
        import ctypes as C
        self.C = C
        self.name = f"{disk} via jmPeripheralDevice"
        jm = C.CDLL(JMLIB)
        iokit = C.CDLL("/System/Library/Frameworks/IOKit.framework/IOKit")
        cf = C.CDLL("/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation")
        cf.CFStringCreateWithCString.restype = C.c_void_p
        cf.CFStringCreateWithCString.argtypes = [C.c_void_p, C.c_char_p, C.c_uint32]
        cf.CFStringGetCString.argtypes = [C.c_void_p, C.c_char_p, C.c_long, C.c_uint32]
        iokit.IORegistryEntrySearchCFProperty.restype = C.c_void_p
        iokit.IORegistryEntrySearchCFProperty.argtypes = [C.c_uint32, C.c_char_p, C.c_void_p, C.c_void_p, C.c_uint32]
        jm.scsiCdbExecute.argtypes = [C.c_uint32, C.c_void_p, C.c_int, C.c_void_p, C.c_long, C.c_bool, C.c_uint8]
        jm.openConnection.argtypes = jm.closeConnection.argtypes = [C.c_uint32]
        self.jm = jm
        arr = (C.c_uint64 * 16)(); n = C.c_int(0)
        if jm.getDeviceList(arr, C.byref(n)) != 0:
            raise Fail("getDeviceList failed")
        key = cf.CFStringCreateWithCString(None, b"BSD Name", 0x08000100)
        self.h = None
        for i in range(n.value):
            v = iokit.IORegistryEntrySearchCFProperty(arr[i], b"IOService", key, None, 1)
            if v:
                buf = C.create_string_buffer(64)
                cf.CFStringGetCString(v, buf, 64, 0x08000100)
                if buf.value.decode() == disk:
                    self.h = arr[i]
        if self.h is None:
            raise Fail(f"{disk} is not a JMicron enclosure disk")
        rc = jm.openConnection(self.h)
        if rc != 0:
            raise Fail(f"cannot open JMicron driver connection (rc={rc & 0xFFFFFFFF:#x}); "
                       "is the QNAP app or its service running?")

    def _cdb(self, cdb, buf, length, direction):
        C = self.C
        c = (C.c_uint8 * len(cdb))(*cdb)
        rc = self.jm.scsiCdbExecute(self.h, c, len(cdb), buf, length, False, direction)
        if rc != 0:
            raise Fail(f"SCSI command {cdb[0]:#04x} failed (rc={rc & 0xFFFFFFFF:#x})")

    def block_size(self):
        buf = (self.C.c_uint8 * 8)()
        self._cdb([0x25] + [0] * 9, buf, 8, 1)  # READ CAPACITY(10)
        return struct.unpack(">I", bytes(buf)[4:8])[0]

    def read(self, lba, n=1):
        buf = (self.C.c_uint8 * (n * SECTOR))()
        self._cdb([0x28, 0, *struct.pack(">I", lba), 0, *struct.pack(">H", n), 0], buf, n * SECTOR, 1)
        return bytes(buf)

    def write(self, lba, data):
        n = len(data) // SECTOR
        buf = (self.C.c_uint8 * len(data)).from_buffer_copy(data)
        self._cdb([0x2A, 0, *struct.pack(">I", lba), 0, *struct.pack(">H", n), 0], buf, len(data), 2)

    def close(self):
        self.jm.closeConnection(self.h)


def preflight(dev):
    """Read-only checks. Returns the original LBA 33 contents and GPT CRCs."""
    bsize = dev.block_size()
    if bsize != SECTOR:
        raise Fail(f"logical block size is {bsize}, must be 512")
    head = dev.read(0, 34)
    lba1 = head[SECTOR:2 * SECTOR]
    if lba1[:8] != b"EFI PART":
        raise Fail("no GPT header at LBA 1")
    hsize, hcrc = struct.unpack_from("<II", lba1, 12)
    entries_lba, n_entries, entry_size, arr_crc = struct.unpack_from("<QIII", lba1, 72)
    hdr = bytearray(lba1[:hsize]); hdr[16:20] = b"\0\0\0\0"
    if zlib.crc32(bytes(hdr)) & 0xFFFFFFFF != hcrc:
        raise Fail("GPT header CRC invalid")
    arr_end = entries_lba + (n_entries * entry_size + SECTOR - 1) // SECTOR - 1
    if entries_lba <= LBA <= arr_end:
        raise Fail(f"LBA {LBA} is inside the GPT entry array (LBA {entries_lba}-{arr_end})")
    arr = dev.read(entries_lba, arr_end - entries_lba + 1)[:n_entries * entry_size]
    if zlib.crc32(arr) & 0xFFFFFFFF != arr_crc:
        raise Fail("GPT entry array CRC invalid")
    for i in range(n_entries):
        e = arr[i * entry_size:(i + 1) * entry_size]
        if e[:16] != b"\0" * 16:
            first, last = struct.unpack_from("<QQ", e, 32)
            if first <= LBA <= last:
                raise Fail(f"LBA {LBA} is inside partition {i + 1} (LBA {first}-{last})")
    orig = head[LBA * SECTOR:(LBA + 1) * SECTOR]
    if orig != b"\0" * SECTOR:
        st = ["is not zero filled", "contains JMB39x wakeup data", "contains JMB39x protocol data"][sector_type(orig)]
        raise Fail(f"LBA {LBA} {st}")
    return orig, (hcrc, arr_crc)


class Session:
    def __init__(self, dev, orig):
        self.dev, self.orig, self.cmd_id, self.dirty = dev, orig, 0, False

    def write(self, data):
        self.dirty = True
        self.dev.write(LBA, data)

    def read(self):
        return self.dev.read(LBA)

    def start(self):
        for i in range(4):
            self.write(wakeup_sector(i))
        self.cmd_id = 1

    def command(self, cmd):
        req = request_sector(VERSION, self.cmd_id, bytes(cmd))
        self.write(jmb_xor(req))
        resp = jmb_xor(self.read())
        if resp == req:
            raise Fail("no JMB39x response detected (controller did not intercept)")
        if not check_crc(resp):
            raise Fail("JMB39x response contains a wakeup sector" if check_crc(jmb_xor(resp))
                       else "CRC error in JMB39x response")
        if resp[:8] != req[:8]:
            raise Fail("invalid header in JMB39x response")
        self.cmd_id += 1
        return resp

    def identify_port(self, port):
        b = 0x01 if VERSION == 1 else 0x02
        resp = self.command([0x00, b, b, 0xFF, port, 0, 0, 0, port] + [0] * 15)
        if resp[16] < 0x20:
            return None
        return resp[16:56].split(b"\0")[0].decode("ascii", "replace").strip()

    def ata(self, port, command, features=0, count=0, lba_low=0, lba_mid=0, lba_high=0):
        cmd = [0x00, 0x02, 0x03, 0xFF, port, 0x02, 0x00, 0xE0, 0x00, 0x00,
               features, 0, count, 0, lba_low, 0, lba_mid, 0, lba_high, 0, 0xA0, 0, command, 0]
        resp = self.command(cmd)
        status = resp[31]
        if status == 0:
            raise Fail(f"no device on port {port}")
        if status & 0xC1 != 0x40:
            raise Fail(f"ATA command {command:#x} failed (status={status:#04x})")
        return resp[32:SECTOR - 16] + b"\0" * 48  # 464 data bytes; rest truncated by protocol

    def restore(self):
        if not self.dirty:
            return True
        try:
            self.dev.write(LBA, self.orig)
            ok = self.read() == self.orig
        except Fail:
            ok = False
        self.dirty = not ok
        return ok


SATA_GEN = {1: "1.5 Gb/s", 2: "3.0 Gb/s", 3: "6.0 Gb/s"}


def sata_link(idf):
    """Decode IDENTIFY words 76 (supported SATA gens, NCQ) and 77 (current negotiated gen)."""
    w76, w77 = struct.unpack_from("<H", idf, 152)[0], struct.unpack_from("<H", idf, 154)[0]
    supported = [SATA_GEN[g] for g in (1, 2, 3) if w76 & (1 << g)] if w76 not in (0, 0xFFFF) else []
    cur = (w77 >> 1) & 0x7
    return {"supported": supported, "current": SATA_GEN.get(cur, f"unknown ({cur})"),
            "w76": f"{w76:#06x}", "w77": f"{w77:#06x}", "ncq": bool(w76 & 0x100)}


def ata_string(buf, word_start, word_end):
    raw = buf[word_start * 2:word_end * 2]
    return bytes(x for pair in zip(raw[1::2], raw[0::2]) for x in pair).decode("ascii", "replace").strip()


ATTR_NAMES = {
    1: "Raw_Read_Error_Rate", 2: "Throughput_Performance", 3: "Spin_Up_Time", 4: "Start_Stop_Count",
    5: "Reallocated_Sector_Ct", 7: "Seek_Error_Rate", 8: "Seek_Time_Performance", 9: "Power_On_Hours",
    10: "Spin_Retry_Count", 12: "Power_Cycle_Count", 18: "Head_Health", 22: "Helium_Level",
    184: "End-to-End_Error", 187: "Reported_Uncorrect", 188: "Command_Timeout", 190: "Airflow_Temperature_Cel",
    191: "G-Sense_Error_Rate", 192: "Power-Off_Retract_Count", 193: "Load_Cycle_Count",
    194: "Temperature_Celsius", 195: "Hardware_ECC_Recovered", 196: "Reallocated_Event_Count",
    197: "Current_Pending_Sector", 198: "Offline_Uncorrectable", 199: "UDMA_CRC_Error_Count",
    200: "Multi_Zone_Error_Rate", 240: "Head_Flying_Hours", 241: "Total_LBAs_Written", 242: "Total_LBAs_Read",
}


def parse_smart(values, thresholds):
    thr = {thresholds[2 + i * 12]: thresholds[3 + i * 12] for i in range(30) if thresholds[2 + i * 12]}
    out = []
    for i in range(30):
        e = values[2 + i * 12: 14 + i * 12]
        if not e[0]:
            continue
        raw = int.from_bytes(e[5:11], "little")
        out.append({
            "id": e[0], "name": ATTR_NAMES.get(e[0], f"Unknown_{e[0]}"),
            "value": e[3], "worst": e[4], "thresh": thr.get(e[0]),
            "raw": raw & 0xFF if e[0] in (190, 194) else raw, "raw_full": raw,
        })
    return out


def read_smart(disk, ports=(0,), dry_run=False, transport="kext", log=None):
    selftest()
    result = {"disk": disk, "time": int(time.time()), "ports": {}}
    dev = (KextDev if transport == "kext" else RawDev)(disk, writable=not dry_run)
    try:
        orig, gpt_crcs = preflight(dev)
        _log(log, f"[{disk}] preflight OK: 512-byte sectors, GPT valid, LBA {LBA} outside partitions and zero-filled",
)
        if dry_run:
            _log(log, f"[{disk}] dry run: nothing written")
            return result
        os.makedirs(BACKUP_DIR, exist_ok=True)
        bpath = os.path.join(BACKUP_DIR, f"lba33-{disk}-{int(time.time())}.bin")
        with open(bpath, "wb") as f:
            f.write(orig)
        blocked = {signal.SIGINT, signal.SIGTERM, signal.SIGHUP, signal.SIGQUIT, signal.SIGTSTP}
        SESSION_LOCK.acquire()
        old_mask = signal.pthread_sigmask(signal.SIG_BLOCK, blocked)
        s = Session(dev, orig)
        try:
            s.start()
            for port in ports:
                p = {}
                p["jmb_model"] = s.identify_port(port)
                if p["jmb_model"] is None:
                    p["error"] = "no device"
                else:
                    idf = s.ata(port, 0xEC)
                    p["model"] = ata_string(idf, 27, 47)
                    p["serial"] = ata_string(idf, 10, 20)
                    p["firmware"] = ata_string(idf, 23, 27)
                    p["sata"] = sata_link(idf)
                    vals = s.ata(port, 0xB0, features=0xD0, count=1, lba_mid=0x4F, lba_high=0xC2)
                    thr = s.ata(port, 0xB0, features=0xD1, count=1, lba_mid=0x4F, lba_high=0xC2)
                    p["attributes"] = parse_smart(vals, thr)
                result["ports"][port] = p
        except Fail as e:
            result["error"] = str(e)
        finally:
            restored = s.restore() or s.restore()  # one retry
            signal.pthread_sigmask(signal.SIG_SETMASK, old_mask)
            SESSION_LOCK.release()
        if not restored:
            _log(log, f"!! [{disk}] LBA {LBA} could NOT be restored. Backup: {bpath}\n"
                      f"!! Restore with: sudo dd if={bpath} of=/dev/r{disk} bs=512 seek={LBA} count=1 (filesystem unmounted)")
            result["restored"] = False
            return result
        # verify the GPT is unchanged
        _, after = preflight(dev)
        result["restored"] = after == gpt_crcs
        _log(log, f"[{disk}] LBA {LBA} restored and verified; GPT CRCs {'unchanged' if after == gpt_crcs else 'CHANGED!'}")
        os.unlink(bpath)
        return result
    finally:
        dev.close()




def _log(log, msg):
    (log or (lambda m: print(m, file=sys.stderr)))(msg)


def enclosure_disks():
    """BSD names of disks attached through the JMicron kext (no root needed)."""
    import subprocess, plistlib, re
    raw = subprocess.run(["ioreg", "-r", "-c", "jmPeripheralDeviceType00", "-a", "-l"],
                         capture_output=True, timeout=30).stdout
    out = []
    def walk(n):
        if isinstance(n, dict):
            b = n.get("BSD Name")
            if b and re.fullmatch(r"disk\d+", b):
                out.append(b); return True
            return any(walk(c) for c in n.get("IORegistryEntryChildren", []))
        return False
    for dev in (plistlib.loads(raw) if raw else []):
        walk(dev)
    return out


# ---------------------------------------------------------------- CLI
# python3 jmsmart.py diskN --ports 0,1   # read both bays through one enclosure disk
# python3 jmsmart.py diskN --dry-run     # read-only safety checks, writes nothing
# python3 jmsmart.py --selftest          # protocol self-test, touches no device
import argparse  # noqa: E402


def print_human(res):
    for port, p in res["ports"].items():
        print(f"\n=== bay/port {port}: {p.get('model') or p.get('jmb_model') or '-'}")
        if "error" in p:
            print("  ", p["error"])
            continue
        print(f"  serial {p['serial']}  firmware {p['firmware']}")
        if "sata" in p:
            s = p["sata"]
            print(f"  SATA link: current {s['current']}  supported {', '.join(s['supported']) or '?'}"
                  f"  NCQ {'yes' if s['ncq'] else 'no'}  (w76={s['w76']} w77={s['w77']})")
        print(f"  {'ID':>3} {'ATTRIBUTE':<26}{'VAL':>5}{'WORST':>6}{'THR':>5}  RAW")
        for a in p["attributes"]:
            thr = "" if a["thresh"] is None else a["thresh"]
            print(f"  {a['id']:>3} {a['name']:<26}{a['value']:>5}{a['worst']:>6}{thr:>5}  {a['raw']}")
    if res.get("error"):
        print("\nERROR:", res["error"])


def main():
    """CLI entry point."""
    ap = argparse.ArgumentParser(description="Read SMART from disks in a QNAP TR-002 / JMicron RAID enclosure (macOS).", formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("disk", nargs="?", help="enclosure disk to tunnel through (default: first one found)")
    ap.add_argument("--ports", default="0,1", help="comma-separated bays (default 0,1)")
    ap.add_argument("--dry-run", action="store_true", help="read-only checks only")
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--transport", choices=["kext", "raw"], default="kext")
    ap.add_argument("--selftest", action="store_true")
    a = ap.parse_args()
    if a.selftest:
        selftest()
        print("selftest OK")
        return
    disk = a.disk or (enclosure_disks() or [None])[0]
    if not disk:
        sys.exit("no JMicron enclosure disk found")
    if a.transport == "raw" and os.geteuid() != 0:
        sys.exit("raw transport needs root")
    try:
        res = read_smart(disk, [int(p) for p in a.ports.split(",")], a.dry_run, a.transport)
    except Fail as e:
        sys.exit(f"refused: {e}")
    if a.json:
        print(json.dumps(res, indent=2))
    else:
        print_human(res)
    sys.exit(0 if res.get("restored", True) and not res.get("error") else 1)


if __name__ == "__main__":
    main()
