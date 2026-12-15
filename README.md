# QNAP TR-002 research + SMART reader for macOS

Reverse-engineering notes on the **QNAP TR-002** 2-bay USB enclosure (JMicron JMS580 USB bridge +
JMS562 RAID controller), and a small Python tool that reads **SMART data from the drives inside it on
macOS**, where `smartctl` can't reach them.

* [`RESEARCH.md`](RESEARCH.md): hardware, firmware package layout, the QNAP macOS app, the SMART
  protocol, and why the enclosure uses BOT instead of UAS (8051 disassembly).
* [`jmsmart.py`](jmsmart.py): SMART reader (library + CLI), a Python port of smartmontools'
  `jmb39x-q2` protocol, with macOS transports.
* [`tools/dis8051.py`](tools/dis8051.py): minimal 8051 disassembler used for the firmware analysis.
* [`tools/jms580_crc.py`](tools/jms580_crc.py): verify or recompute the CRC fields of a JMS580 image.
* [`tools/jmflash_dump.py`](tools/jmflash_dump.py): read-only dump of the JMS580's SPI flash and settings NVRAM,
  using the same commands as QNAP's updater (needs the same setup as jmsmart's `kext` transport).

The firmware image is **not** included. Get it from QNAP if you want to reproduce the analysis.

## jmsmart quick start

Requirements: macOS, Python 3.9+, no third-party packages. The default `kext` transport needs QNAP
External RAID Manager **installed** (it uses its `libjmUsbScsi.dylib` and JMicron kext) but **not
running**, because the app holds exclusive access:

```sh
sudo launchctl disable system/com.qnap.raidmanager   # stop the background service
sudo launchctl bootout system/com.qnap.raidmanager
# and quit the QNAP External RAID Manager app
```

```sh
python3 jmsmart.py --selftest              # protocol self-test, touches no device
python3 jmsmart.py --dry-run               # read-only safety checks on the first enclosure disk
python3 jmsmart.py diskN --ports 0,1       # SMART for both bays through one disk
python3 jmsmart.py diskN --json            # machine-readable output
```

As a library:

```python
import jmsmart
res = jmsmart.read_smart("disk4", ports=[0, 1])
for port, drive in res["ports"].items():
    print(port, drive.get("model"), drive.get("attributes"))
```

`--transport raw` uses `/dev/rdiskN` instead (root, and only when no filesystem holds the disk).

### How it works, and the risk

The controller only accepts management commands as specially scrambled 512-byte sectors **written to
LBA 33** of an enclosure disk. jmsmart:

1. refuses unless the logical block size is 512, the GPT is valid, LBA 33 is outside the GPT entry
   array and every partition, and LBA 33 is all zeros;
2. saves the original sector (also to `~/.cache/jmsmart/`), blocks signals for the session;
3. sends only read-type commands (IDENTIFY, SMART READ VALUES / THRESHOLDS);
4. writes the original sector back, checks it, and checks that the GPT CRCs haven't changed.

A disk partitioned with a standard 128-entry GPT has its entry array at LBA 2–33, so the tool will
refuse to use it. ZFS-created GPTs (9 entries) leave LBA 33 free.

## ⚠️ Disclaimer: no warranty

**This software and information are provided "AS IS", WITHOUT WARRANTY OF ANY KIND**, express or
implied, including but not limited to the warranties of merchantability, fitness for a particular
purpose and non-infringement. `jmsmart.py` **writes to a raw sector of your disk**. A bug, power
loss, unplugged cable or firmware quirk could corrupt data or a partition table. Have backups. You use
it entirely at your own risk; the authors are not liable for any damage or data loss.

The firmware notes are for interoperability and education. Nothing here has been flashed or tested as
a firmware modification. Don't flash modified firmware unless you accept bricking the enclosure.

Not affiliated with, endorsed by, or supported by QNAP Systems, Inc. or JMicron Technology Corp.
"QNAP", "TR-002" and "JMicron" are trademarks of their respective owners and are used here only to
identify the hardware.

## License

[GPL-2.0-or-later](LICENSE), the same license as [smartmontools](https://www.smartmontools.org/),
whose `dev_jmb39x_raid.cpp` (© 2019-22 Christian Franke, based on JMraidcon by Werner Johansson)
the SMART protocol code is ported from.
