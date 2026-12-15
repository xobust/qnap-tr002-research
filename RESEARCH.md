# QNAP TR-002 — firmware & protocol research

Notes from reverse-engineering the QNAP TR-002 2-bay USB enclosure on macOS (Apple Silicon).
Everything here was done **read-only** against the enclosure, except the SMART
protocol (which writes to and restores one sector — see §4). No firmware was modified or flashed.

The firmware package itself is **not** included (QNAP copyright). Download `TR-002-1.3.0.img`
from QNAP's TR-002 download page to follow along. SMART reader: [`jmsmart.py`](jmsmart.py);
disassembler: [`tools/dis8051.py`](tools/dis8051.py).

---

## 1. Hardware

| Item | Value |
|---|---|
| USB ID | `1c04:0012` (QNAP Systems, Inc. / "TR-002"), bcdDevice 0x6110 |
| USB front end | **JMicron JMS580** (USB 3.2 Gen 2 → SATA) — firmware `v186.01.01.00` |
| RAID / SATA controller | **JMicron JMS562** (8051 core, SPI flash, hardware RAID0/1/JBOD, "USB 3.0 & eSATA → dual SATA") — firmware `v169.03.00.15` |
| Data path | Mac → USB → JMS580 → SATA/eSATA → JMS562 → 2× SATA disks |
| macOS driver stack | Apple `IOUSBMassStorageDriver` (BOT) + QNAP/JMicron kext `com.jmicron.driver.jmPeripheralDevice` 2.0.15 (`/Library/Extensions/jmPeripheralDevice.kext`), which replaces the SCSI peripheral driver for the QNAP USB IDs and provides a user client (`jmPeripheralDeviceType00UserClient`) |
| Disks seen | one BSD disk per bay ("TR-002 DISK00", "TR-002 DISK01") in individual mode |
| Link | The included USB-A→C cable on a USB-A port negotiates 5 Gb/s; 10 Gb/s needs a USB-C port and a ≥10 Gb/s C-C cable. |

The JMS580**B** firmware in the package is for the **TR-002B** hardware revision (USB PID `0xE013`); the original TR-002 (PID `0x0012`) uses the plain JMS580 image.

## 2. Firmware package (`TR-002-1.3.0.img`)

A plain zip (stored, no compression):

```
JMS562-TR002_v169.003.000.015_20220107_meta.bin   262144 B  (2 identical 128 KiB copies)
JMS580-QNAP-Release-v186.01.01.00-20210426.bin     67072 B  (TR-002,  PID 0x0012)
JMS580B-QNAP-Release-v186.02.00.02-20241210.bin    67072 B  (TR-002B, PID 0xE013)
TR-002_fw_update.cfg                                 287 B
```

`TR-002_fw_update.cfg`:
```
[Global]  VERSION=1.3.0
[JMS562]  VERSION=v169.03.00.15  FILENAME=JMS562-TR002_v169.003.000.015_20220107_meta.bin
[JMS580]  VERSION=v186.01.01.00  FILENAME=JMS580-QNAP-Release-v186.01.01.00-20210426.bin
[JMS580B] VERSION=v186.02.00.02  FILENAME=JMS580B-QNAP-Release-v186.02.00.02-20241210.bin
```

### 2.1 JMS580 image layout (`0x10600` bytes)

| File offset | Content |
|---|---|
| `0x00000–0x003FF` | Header: `01 00 15 2d 05 80 …` (JMicron default VID/PID 152d:0580), "JMicron JMS580", version bytes |
| `0x00400–0x103FF` | **8051 code; code address 0 = file offset 0x400.** Vector table at 0x400 (`LJMP 0xA8B4` reset, interrupt vectors follow) |
| `0x103F8–0x103FF` | 8-byte trailer: v186.01.01.00 `04 00 53 7a ab 10 35 e7`, v186.02.00.02 `7b f5 68 8f 1b f6 25 48` — presumably version/checksum, algorithm unknown (§6) |
| `0x10400–0x105FF` | **QNAP settings block** (loaded into XRAM at `0x3900`): VID/PID (`04 1c 12 00`), flag bytes, USB string descriptors "QNAP Systems, Inc.", "TR-002", serial, SCSI inquiry strings "QNAP    TR-002", signature `"HD"` at `0x104E0`, "BC0I" at `0x104F0` |

USB descriptors in the code area (file offsets; subtract 0x400 for code addresses):

| File offset | Descriptor |
|---|---|
| `0x20CD` | UAS interface alt-setting 1 (4 endpoints, protocol 0x62), SuperSpeed variant, 77 bytes incl. companions/pipe-usage |
| `0x211A` | UAS interface alt-setting 1, High-Speed variant, 53 bytes |
| `0x214F`, `0x21EB` | Device descriptors |
| `0x216B`, `0x218B` | Configuration descriptors, wTotalLength 32 — **BOT only** |
| `0x21FD` | SuperSpeed configuration descriptor, wTotalLength 44 — **BOT only** |
| `0x2174…0x2206` | BOT interface descriptors (alt 0, 2 endpoints, protocol 0x50) |

### 2.2 JMS562 image

256 KiB = two identical 128 KiB copies (likely primary + fallback). Config block at `0x400`:
strings "RAID0 RAID1 JBOD Reserved", "JMS56X H/W RAID", "JMicron Technology Corp.", ASCII `197B0562`,
and the little-endian request codes **`0x197B0393`** and `0x197B0001` at `0x4D4`.
`0x197B0393` is exactly the request code smartmontools uses for its `jmb39x-q` / `jmb39x-q2` (QNAP) variants,
which confirms the SMART protocol in §4. No readable settings table — the standby default is not visible without disassembly.

## 3. QNAP External RAID Manager (macOS app, v1.3.9.1711)

* `/Applications/QNAP External RAID Manager.app` (Qt) + root service
  `/Library/QNAP/QNAP External RAID Manager/…Service.app` (launchd label `com.qnap.raidmanager`, KeepAlive).
  GUI ↔ service talk over a Qt local socket (private protocol, not reversed).
* Hardware access goes through `Contents/Frameworks/libjmUsbScsi.dylib` → kext user client:
  `getDeviceList(uint64 *handles, int *n)`, `openConnection(h)` (IOServiceOpen + scalar method 0),
  `closeConnection(h)` (scalar method 1), **`scsiCdbExecute(h, cdb, cdblen, buf, buflen, bool, dir)`**
  (struct method 3; `dir` 1 = data-in, 2 = data-out), `ataCbExecute` (method 2, 0xDF vendor CDB — rejected
  by this enclosure with `kIOReturnError`), plus flash/NVRAM/GPIO helpers (`jmSerialFlash*`, `jmGetNVRAM`, …).
* **The GUI holds an exclusive user client on both disks while open** (`IOServiceOpen` → `kIOReturnExclusiveAccess`
  for anyone else). It also polls SMART on a timer (`SmartPollingSetting`), which can wake sleeping disks.
* **No standby/spin-down timer is exposed.** `JBODRaidMgrMan::setStandbyModeTime` / `getStandbyModeTime` /
  `getDiskSmartInfo` are empty stubs (`mov w0,#0; ret`); the SDK's `_SetStandbyTimer` (→ `_ModifyRaidParam`)
  has no callers. Disk sleep is therefore decided by enclosure firmware defaults and/or macOS `disksleep`.
* The firmware updater validates images: error strings `ERROR_CHECKSUM`, `ERROR_HEADER_ID`, `ERROR_PID`,
  `ERROR_MANUFACTURER_NAME`, `ERROR_PRODUCT_NAME`, `ERROR_CHIP_VERSION`, `ERROR_CODE_BASE`, `ERROR_BOND_FLAG`,
  `ERROR_VERIFY`, plus a downgrade warning. The checksum algorithm lives in `QNAPRaidMgr` (not yet reversed).

## 4. SMART access (working)

`smartctl` can't talk to the disks on macOS (no SCSI pass-through for USB). The enclosure speaks JMicron's
RAID-management protocol as reverse-engineered by smartmontools (`dev_jmb39x_raid.cpp`, variant **`jmb39x-q2`**,
"QNAP TR-002", request code `0x197B0393`, identify byte `0x02`):

* Requests are 512-byte sectors (XOR-scrambled with a fixed table, CRC with poly 0x04C11DB7 / init 0x52325032)
  written to **LBA 33** of one enclosure disk; the controller answers in the same sector.
  Session = save LBA 33 → 4 wake-up sectors → commands → restore original sector.
* Only data-in commands: JMB identify, ATA IDENTIFY, SMART READ VALUES / THRESHOLDS (response truncated to 464 bytes).
* One session through the first bay's disk reads **both bays** (port 0 and 1); the other disk is never written.
* Writing via `/dev/rdiskN` fails with `EBUSY` while a filesystem (e.g. ZFS) holds the disk, so the reader uses the kext path:
  SCSI READ(10)/WRITE(10) through `scsiCdbExecute` — no root, disk stays mounted.
  The QNAP GUI **and** its service must be stopped (`sudo launchctl disable system/com.qnap.raidmanager`).
* Safety: LBA 33 must be zero-filled and outside the GPT array and all partitions (a typical GPT has
  its entry array at LBA 2–33 for 128 entries, so this only works with a smaller array, e.g. ZFS-created GPTs with 9 entries at LBA 2–4), original backed up, signals blocked until restore, sector + GPT CRCs verified after.
* Tested repeatedly with a mounted ZFS mirror: LBA 33 restored, GPT unchanged, pool healthy.

## 5. Why the TR-002 uses BOT instead of UAS

macOS binds `IOUSBMassStorageDriver` to interface class 08 / subclass 06 / **protocol 0x50 (Bulk-Only)**;
Apple's UAS driver is not loaded. The JMS580 firmware *contains* UAS descriptors but doesn't offer them.

Disassembly of `JMS580-QNAP-Release-v186.01.01.00` (code base = file 0x400; addresses below are code addresses):

**Configuration-descriptor builder (`0x44D0`–`0x45CB`)** copies a BOT-only configuration (selected by speed)
into XRAM buffer `0x4ACE` via `LCALL 0x8026` (memcpy), then optionally appends the UAS alt-setting:

```
453e  JNB  0x20.2, 4544        ; flag bit 0x20.2 set      -> skip UAS
4544  MOV  DPTR,#0x44F1
4547  MOVX A,@DPTR
4548  JB   ACC.6, 454e         ; settings bit 6 clear     -> skip UAS
454e  JNB  0x21.6, 4597        ; choose SuperSpeed / High-Speed variant
4551  R6:R7 = 0x1CCD, len 0x4D -> append SS UAS interface   (file 0x20CD)
459d  R6:R7 = 0x1D1A, len 0x35 -> append HS UAS interface   (file 0x211A)
```

So UAS is offered only if **XRAM `0x44F1` bit 6 = 1** and **bit `0x20.2` = 0**.

**Where `0x44F1` comes from (`0x21C1`–`0x21DC`):** if XRAM `0x39E0` holds `"HD"` (the QNAP settings block loaded at
XRAM `0x3900`), copy XRAM `0x39E7` → `0x44F1` and `0x39F3` → `0x44F2`. XRAM `0x39E7` = **file offset `0x104E7`**.

* `0x104E7` = **`0x00`** in both v186.01.01.00 (TR-002) and v186.02.00.02 (TR-002B) → bit 6 = 0 → **UAS off by QNAP's settings**.

**Second, forced path (`0x757E`, called from `0x8E08`):** when XRAM `0x44F9` = 0 and `0x48CB` ≠ 0, copies an alternate
record (`0x48CB` → `0x44FA`, 8 B; `0x48D3` → `0x4502`, 16 B), then:

```
75a4  MOVX A,@0x44F1 ; 75af ANL A,#0xBF ; 75b1 MOVX @0x44F1,A   -> bit 6 (UAS) cleared unconditionally
75b5  ANL A,#0xFB                                               -> bit 2 cleared
```

`0x48CB` is never written by a direct `MOV DPTR` store — probably filled by a block read (chip NVRAM / JMS562) at runtime. Not traced further.

Other bits of `0x44F1` used nearby: bit 5 → sets XRAM `0x4172` = 1; bit 1 → `SETB 0x27.0`; bit 4/2 interplay at `0x75CA`–`0x75E6`.
Bit `0x20.2` is set/cleared at `0x7654`–`0x766A` depending on XRAM `0x4593` and the result of `LCALL 0xBE9A`; also cleared at `0x037D`, `0x5EE1`.

### Conclusion
UAS is disabled by QNAP's configuration (settings byte `0x104E7`), with an additional code path that force-clears the
UAS bit. Likely intentional (stability with the JMS562 behind the JMS580).

## 6. Known UAS issues in the JMicron family

No JMS580-specific (`152d:0580`) UAS quirk was found, but sibling chips have a consistent history:

| Chip | Problem | Linux fix |
|---|---|---|
| JMS561U (`152d:1561`) | Stalls during large copies | UAS disabled (`IGNORE_UAS` proposal) |
| JMS567 (`152d:0578` IDs) | Failures after mounting a filesystem | `US_FL_BROKEN_FUA` |
| JMS583 / JMS583Gen2 (`152d:0583`) | Fails REPORT SUPPORTED OPERATION CODES "like other JMS5xx" | `US_FL_NO_REPORT_OPCODES` |
| JMS578 | TRIM broken in UAS mode | kernel bug 200679 |

macOS has no user-tunable equivalent of `unusual_uas.h`.

## 7. Patching to enable UAS — assessment (not done)

| Step | Difficulty | Notes |
|---|---|---|
| Edit | Easy | `0x104E7`: `0x00` → `0x40`; optionally code `0x75AF` = file `0x79AF` (`54 BF`, `ANL A,#0xBF`) → `54 FF` |
| Checksum | Not needed for the settings byte | The QNAP updater checks no checksum for the JMS580 (§10), and the settings block has none. Whether the boot ROM checks the 8-byte code trailer is still unknown; it only matters if code is patched. |
| Flash | Moderate | Via QNAP updater with a modified package (version/PID/name checks) or `libjmUsbScsi` flash calls. Unmount everything on the enclosure and keep the host awake. |
| Recovery | Uncertain | A QNAP forum report shows a failing TR-002 enumerating as generic "JMICRON JMS580" (ROM fallback?) — but the QNAP app matches on QNAP IDs, so reflashing might need JMicron's own tool. Unverified. |
| Payoff | Low | Two HDDs behind one SATA link gain little from UAS; the USB link speed matters more. |

Recommendation: don't flash. If UAS matters, use a different enclosure. Possible next read-only step: reverse the
checksum routine in `QNAPRaidMgr` to know whether a patched image would pass the updater.

## 8. How to reproduce

```sh
# unpack (into a fresh directory)
mkdir fw && cd fw && unzip ../TR-002-1.3.0.img

# descriptor builder / UAS gate
python3 ../tools/dis8051.py JMS580-QNAP-Release-v186.01.01.00-20210426.bin 0x400 0x44d0 0x45d0
# settings byte loader
python3 ../tools/dis8051.py JMS580-QNAP-Release-v186.01.01.00-20210426.bin 0x400 0x21a0 0x21f0
# forced clear
python3 ../tools/dis8051.py JMS580-QNAP-Release-v186.01.01.00-20210426.bin 0x400 0x757e 0x75e8
# the UAS settings byte
xxd -s 0x104e0 -l 0x10 JMS580-QNAP-Release-v186.01.01.00-20210426.bin

# SMART (QNAP app + service must be off)
python3 ../jmsmart.py --dry-run          # read-only checks
python3 ../jmsmart.py diskN --ports 0,1
```

## 9. Link speed and the SATA side

* With a ≥10 Gb/s USB-C cable (a Thunderbolt 4 cable works) on a USB-C port, macOS reports "Up to 10 Gb/s"
  (`system_profiler SPUSBDataType`).
* Raw sequential reads of two HDDs (~265 MB/s each), via `dd` from `/dev/rdiskN`:

  | | 5 Gb/s link | 10 Gb/s link |
  |---|---|---|
  | One disk | ~265 MB/s | ~265 MB/s |
  | Both disks at once (total) | 314 MB/s | **371 MB/s** |

  Two disks alone could deliver ~530 MB/s, so with 10 Gb/s the limit is no longer USB bandwidth.
* Drive-side SATA links, from ATA IDENTIFY words 76/77 over the jmb39x protocol (`jmsmart.py` prints them): both
  drives at **6.0 Gb/s**, NCQ supported. NCQ can't help: BOT sends one command at a time.
* The JMS580↔JMS562 link is not visible. Neither firmware image has strings for SATA, port multiplier, FBS or link
  speed, and the JMS580 register map isn't public. The JMB identify response has `03` at offsets 0x1F0 and 0x1F4 for
  both ports. That might be the link generation (Gen3), but it's unconfirmed.
* Most likely cause of the ~30% loss with both disks: BOT allows only one outstanding command for the whole enclosure
  (macOS caps each command at 1 MiB). The JMS562 may also switch its single host link one command at a time. These two
  can't be told apart without UAS.

## 10. QNAP updater: no checksum on the JMS580 path

Disassembled `QNAPRaidMgr` (macOS app, arm64 slice; C++ symbols present):

* JMS580 path: `JMRaidMgrMan::firmwareUpdate(ulong, uchar*, type)` → `firmware580Update` → `_JMS580SerialFlashProgramming`
  → `fn_DownloadFlashBin580`. Checks are only:
  * `fn_checkLoadBinFileMatch`: chip info (CDB `E0 F4 E7`) says "580", file bytes 0x15–0x17 = "580", 0x21–0x23 = 0.
  * After writing: read back 0x0–0x103FF and compare (skips 0x200–0x3FF).
  **No checksum is computed or compared.** The 8-byte trailer at 0x103F8 is just written along with the code.
* Write: file 0x0–0x103FF goes to flash 0 (`fn_WriteBuffer580`). **Only if chip-info byte 6 == 0**, the 512-byte
  QNAP settings block (file 0x10400–0x105FF) is also written to NVRAM 0x11000 (`JM_SetNVRAM_356`) and read back.
* `ERROR_CHECKSUM` / `ERROR_HEADER_ID` / `ERROR_CODE_BASE` belong to the other path, `firmwareUpdate(int, ulong, uchar*)`,
  which updates the JMS562 over the RAID protocol (`QIPCRAIDHelper::opendev/readdev/writedev`).
* The settings blocks of the TR-002 and TR-002B images differ only in the PID bytes → **no checksum in the settings block**.
  The UAS byte (0x104E7) is in that block, outside the code area covered by the trailer.

Read commands (all data-in; used by [`tools/jmflash_dump.py`](tools/jmflash_dump.py)):

| What | CDB | Data |
|---|---|---|
| Chip info | `E0 F4 E7 00 00 00 00 00 00 00 00 00` | 16 bytes; bytes 8–11 ASCII chip ("5801"), byte 6 = flag above |
| Flash size | `3C 03 00 000000 000004 00` (READ BUFFER, descriptor mode) | `0A` + 24-bit capacity |
| Flash data | `3C 01 00 <offset24> <len24> 00` (READ BUFFER, vendor mode), 0x400 chunks | flash bytes |
| NVRAM | `DF 10 <len24> 00 00 00 <addr24> FA` | e.g. 0x200 bytes at 0x11000 = settings |

## 11. A real unit: flash dump, and UAS vs. the QNAP kext

Dump of one TR-002 (PID 0x0012), taken read-only with `tools/jmflash_dump.py`:

* Chip info `f4 e7 15 2d 05 80 01 00 35 38 30 31 ba 01 01 00` → "5801", **byte 6 = 0x01**, so **the QNAP updater does
  not write the settings block on this unit**. Changing the UAS byte would need a direct NVRAM write.
* Flash capacity 0x10400. The chip *runs* v186.01.01.00: chip-info bytes 12–15 = `ba 01 01 00`, which is what
  QNAPRaidMgr's `_JMS5xxGetFWVer` displays. But the READ BUFFER **buffer 0** image has header **v186.01.00.09** and
  different code. Hypothesis: A/B banks. The updater writes via WRITE BUFFER mode 0 with buffer IDs 6 and 14, and its
  reader supports buffer 0 or 1 (`jmflash_dump.py --buffer 1`), so buffer 0 may be the inactive bank with the previous
  firmware. **Confirmed:** buffer 1 is byte-identical to the package's v186.01.01.00 image over 0x0–0x103FF,
  except 0x3FC–0x3FF (image `78 46 e5 b7`, flash zeros; inside the area the updater skips). Buffer 0 holds the previous
  v186.01.00.09. 0x200–0x20F looks like a per-image descriptor (`5a c3 69 e1 00 00 00 00 "0003"` + the last 4 trailer
  bytes). How the active bank is selected, and whether the boot ROM falls back to the other bank, is still unknown.
  Dump your own unit (both buffers) before any experiment.
* Same UAS logic as in v186.01.01.00: gate at file 0x4944, settings copy at 0x25CD, UAS descriptors at 0x20CD/0x211A,
  force-clear path shifted by 0x108 (`0x48CB` reference at file 0x787C, `ANL A,#0xBF` at 0x78A7).
* NVRAM 0x11000 matches the package's settings block except the serial-number string. UAS byte = 0x00.

Would `jmPeripheralDevice.kext` (needed for SMART and flash access) still attach if the bridge offered UAS? **Very likely:**

* Personality `jmPeripheralDeviceType00`: `IOProviderClass` = `IOSCSIPeripheralDeviceNub`, `Peripheral Device Type` = 0,
  probe score 90000. The `Identifiers` (USB VID/PID) dictionary isn't a standard matching key, and the kext has no `probe()`.
* The kext imports only SCSI Architecture Model classes (`IOSCSIPeripheralDeviceType00`, `IOSCSIPrimaryCommandsDevice`,
  `IOSCSIProtocolInterface`). It has no USB or `IOUSBMassStorage` symbols, so it doesn't depend on BOT.
* BOT today: `IOUSBMassStorageDriver` → `IOSCSILogicalUnitNub` → `jmPeripheralDeviceType00`. With UAS, Apple's
  `IOUSBMassStorageUASDriver` (bInterfaceProtocol 98) also publishes SCSI peripheral nubs, so the same personality matches.
  Vendor CDBs go through the generic SCSITask path.
* Not verified on hardware.

## 12. Changing the settings byte alone does NOT enable UAS

Traced in v186.01.01.00 (the running bank 1; code addresses = file offset − 0x400):

```
reset 0xA8B4 → LJMP 0xC079 → LCALL 0x8DC0 (init, straight-line):
  0x8E02  LCALL 0x1FFE   settings loader; at 0x21C1: if XRAM 0x39E0 == "HD", 0x44F1 = settings[0xE7]
  0x8E05  LCALL 0x8C88
  0x8E08  LCALL 0x757E   the 0x44F9/0x48CB test only gates an 8+16-byte record copy; both branches reach
                          0x75A4 → 0x75AF ANL A,#0xBF → 0x44F1 bit 6 (UAS) cleared, unconditionally
```

* All writes to `0x44F1` in the firmware: the settings copy (0x21D4) and clears (0x75B1/0x75B4, 0x75D4, 0x75E6,
  and 0x4A2B, an unconditional `ANL #0xBF` in the ATAPI-detection path 0x4A27, called from 0x0EA4 when IDENTIFY PACKET
  DEVICE (0xA1) succeeds; see the 0x20.2 section). **Nothing ever sets bit 6 after init**, so the descriptor builder (0x453E) never sees it.
* Bank 0 (v186.01.00.09) has the same clear (`ANL A,#0xBF` at file 0x78A7).
* So QNAP forces BOT **in code**, after loading the settings. That looks deliberate, not a default.
* Enabling UAS would therefore need a **code patch** (e.g. file 0x79AF `54 BF` → `54 FF`; the 0xBF clear at
  0x75E4 only runs if settings bit 4 is set), **plus** the settings byte (0x40), plus the 0x20.2 condition (already 0 for ATA disks, see the 0x20.2 section).
  A code patch brings back the open risks: the trailer at 0x103F8 (its last 4 bytes are repeated in the 0x200 descriptor,
  which suggests the boot ROM checks it), and how the active bank is selected.

## 13. Who checks the trailer? Not the updater, not the JMS580 firmware

* **Image layout:** header at 0x200 = `5A C3 69 E1` · `00 00 00 00` · `"0003"` · **trailer[4:8]**. QNAP's images have
  a 32-bit value at 0x3FC (`78 46 e5 b7` / `36 c8 25 84`) that reads back as zero from the chip. Footer `"0003"` at 0x103EC,
  trailer at 0x103F8 = A (4 bytes) + B (4 bytes).
* **Algorithm not found.** Using all three known images (bank 0, 1.3.0, TR-002B), A, B, the full 8 bytes and the 0x3FC value don't match: sum8/16/32,
  word sums (LE/BE), xor32, Adler-32, CRC-16 (12 polys), CRC-32 (6 polys incl. 04C11DB7/1EDC6F41, all reflect/init/xorout
  combinations), MD5/SHA-1/SHA-256 slices, over 0–0x3F8, 0x400–0x103EC/F0/F8/FC, 0–0x200, 0x200–0x3FC and combinations.
* **JMS580 firmware download path** (v186.01.01.00): SCSI opcode switch at 0x4DD5 → WRITE BUFFER `0x3B` → 0x9784.
  QNAP's "6/14" are WRITE BUFFER **modes**: 0x0E = download microcode with offsets, save, defer activate; 0x0F = activate.
  * Mode 0x0E (data at 0x93F1): offset 0 resets the page counter (0x4BE0) and runs 0xB0F6; every later chunk must arrive at
    the expected offset (else sense 0x3D) and runs 0xAC67. The write base depends on bank flag `0x4132`: page 0x200 (+0x210) when 0,
    page 0x000 (+0x010) otherwise. So the chip writes the **inactive** bank, probably 128 KiB apart in a 256 KiB SPI flash.
  * Mode 0x0F (0x97AD): requires the counter to equal 0x104 (= full 0x10400 image), else sense 0x3D; then 0xC583 only
    sets a deferred action (0x4161 = 3, 0x4163 = 2, bit 0x20.6).
  * **No checksum is computed anywhere on this path,** and the firmware never builds or compares the header magic
    (none of the `MOV A,#0x5A` sites is followed by C3/69/E1).
* **Conclusion:** if anything checks the trailer, it's the **JMS580 mask-ROM boot loader**, which picks a bank at power-on
  (the header at 0x200 with magic + trailer B is the obvious thing for it to read). We don't have that ROM.
  A patched image would be downloaded and activated without complaint; at the next power-on the ROM either boots it,
  rejects it (presumably falling back to the other bank, which also forces BOT), or misbehaves. That's unknown.
* Possible next steps: (1) solve the CRC from the 3 samples with CRC RevEng (arbitrary polynomials); (2) look for a vendor command that
  reads code space (MOVC) to dump the mask ROM; (3) collect more JMS580 images from other vendors as samples.

## 14. Image CRCs solved; boot ROM not readable

**CRC scheme** (as documented by [atem32/JMicron-JMS580-JMB575-PH8057-Firmware](https://github.com/atem32/JMicron-JMS580-JMB575-PH8057-Firmware),
`docs/firmware-layout.md`): reverse the bytes of each 32-bit word, `zlib.crc32`, complement, bit-reverse the 32-bit result, store big-endian.
My earlier brute force missed it because of the word byte-swap and the final bit reversal.

| Field | Range | Stored at |
|---|---|---|
| Header | `[0x000:0x1FC]` | 0x1FC |
| Metadata | `[0x000:0x200] + [0x200:0x3FC]` | 0x3FC (reads back as 0 from the chip) |
| Code = trailer A | `[0x400:0x103F8]` | 0x103F8 |
| Full = trailer B | `[0x000:0x200] + [0x400:0x103FC]` | 0x103FC, mirrored at 0x20C |

Verified on QNAP TR-002 1.3.0, TR-002B 1.3.0 and both banks read from a TR-002 (all fields match; the chip stores 0 at 0x3FC).
`tools/jms580_crc.py IMAGE [--fix OUT]` verifies or recomputes them. Tested: `--fix` on the original image changes nothing; on a
copy with the 1-byte UAS patch (0x79B0 `BF`→`FF`) it updates exactly 0x20C, 0x3FC, 0x103F8 and 0x103FC.

**Boot ROM:** not readable through the running firmware. `0xDF` (12-byte CDB, memory type in byte 11) dispatches at 0x557B:
`FA` flash/NVRAM read, `FB` write, `FD` XDATA read (memcpy into 0x3500), `FE` XDATA write, `FF` fixed block at XDATA 0x7058,
`E0`–`E3` info handlers. There's no code-space (`MOVC`) read. The known ROM dump method (BertoldVdb/jms578flash `-dumprom`) **wipes
the SPI flash** so the chip falls into ROM recovery mode, then uploads a stub. Not acceptable on a working unit, and unnecessary now that the CRCs are known.

What remains unknown for a UAS experiment: how the boot ROM picks the bank, and whether it falls back if the new one is bad (a patched image would go to the
inactive bank through WRITE BUFFER 0x0E/0x0F, leaving the current bank intact); the NVRAM write for the settings byte.

## 15. The second UAS condition, bit `0x20.2`: "current device is ATAPI"

The descriptor builder offers UAS only if `0x44F1` bit 6 = 1 **and** bit `0x20.2` = 0 (0x453E). Traced in v186.01.01.00:

* **Writers of 0x20.2:** `CLR` at 0x037D and 0x5EE1 (resets); `MOV 0x20,A` at 0x8317 (restores bytes 0x20/0x21 from XDATA 0xB000
  when it starts with "JM"; saved at 0x81BC, so state survives a warm restart). The only real decision is at **0x7654**:
  ```
  if XRAM[0x4593] != 0:                       ; multi-device (LUN per SATA port) mode
      C = 0xBE9A(R7 = XRAM[0x4180])           ; per-device record at 0x4182 + n*0x36: C = 0 if byte0 bit 4 is set
      0x20.2 = !C                             ; i.e. 0x20.2 = record[n].bit4
  next state = 0x20.2 ? 0x0C8A : 0x4F63
  ```
  (0xC66B `ORL 0x20,#0x45` and 0x5C70 `INC 0x20` are data, not code.)
* **Record bit 4** is set only at 0x4A58, inside **0x4A27**. That routine also clears the UAS bit (0x4A2B), copies identify
  strings (from 0x3A36 and 0x3A14, the model/serial offsets of an IDENTIFY buffer at 0x3A00) into the record, and is called from
  0x0EA4 only when the bridge's own ATA command block reports success (`0x493D & 0xE1 == 0x40`, DRDY with no BSY/DF/ERR) for
  command **0xA1 = IDENTIFY PACKET DEVICE**. The command byte 0x4932 is otherwise loaded with 0xEF/0xEC/0x2F/0xB0
  (SET FEATURES, IDENTIFY DEVICE, READ LOG EXT, SMART).
* **Meaning:** 0x20.2 = "the current device is ATAPI" (optical/tape). ATAPI devices are never offered UAS. For ATA hard disks,
  IDENTIFY PACKET DEVICE aborts, 0x4A27 never runs and **0x20.2 stays 0**. So on a TR-002 with HDDs this condition already allows
  UAS; the only blocker is the unconditional clear at 0x75AF (§12).
* **Correction to §12:** 0x4A27 is the ATAPI-detection path, not a BOT class-request (Get Max LUN) handler as I first guessed.
* Related: 0x4593 is only ever written as 0 directly (0x01A9, 0x5F0F). When it's nonzero, 0x0AC9 loads the device count (0x2B) from a table at
  0x459D. Where it's set wasn't found (probably an indirect or computed write). It doesn't matter for HDDs, since the 0xBE9A record bit stays 0 either way.

## 16. Sources

* smartmontools `dev_jmb39x_raid.cpp` (7.5): https://sources.debian.org/src/smartmontools/7.5-2/dev_jmb39x_raid.cpp
* smartctl man page (`-d jmb39x-q2` "used by QNAP TR-002"): https://man.archlinux.org/man/smartctl
* smartmontools ticket 1674 (QNAP / JMS562): https://www.smartmontools.org/ticket/1674
* smartmontools ticket 1314 (`jms56x`): https://www.smartmontools.org/ticket/1314
* atem32, JMS580/JMB575 (PH8057) firmware research (CRC layout): https://github.com/atem32/JMicron-JMS580-JMB575-PH8057-Firmware
* BertoldVdb, jms578flash (boot ROM dump wipes flash): https://github.com/BertoldVdb/jms578flash
* JMicron JMS580 product brief (UASP compliant): https://www.jmicron.com/file/download/1153/JMS580.pdf
* JMicron JMS562 product brief: https://www.jmicron.com/file/download/1036/JMS562_Product+Brief.pdf
* QNAP TR-002 specs: https://www.qnap.com/en/product/tr-002/specs
* QNAP community, TR-002 seen as "JMICRON JMS580": https://community.qnap.com/t/tr-002-not-recognized-after-host-reboot/5284
* Linux: NO_REPORT_OPCODES for JMS583Gen2: https://patchwork.kernel.org/project/linux-usb/patch/20230312090745.47962-1-yaro330@gmail.com
* Linux: BROKEN_FUA for JMS567: https://lore.kernel.org/all/15127507123740@kroah.com/T/
* Linux: disable UAS for JMS561U: https://lore.kernel.org/all/20200125170030.25331-1-timschumi@gmx.de/
* Kernel bug 200679, JMS578 TRIM in UAS mode: https://bugzilla.kernel.org/show_bug.cgi?id=200679
* QNAP standby FAQ: https://www.qnap.com/en/how-to/faq/article/why-cant-my-nas-drives-enter-standby-mode
