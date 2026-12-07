#!/usr/bin/env python3
"""Test the user-space BOT imager and SCSI validators against a simulated
mass-storage device (benign and hostile firmware behaviours). No root/hardware."""
import errno
import hashlib
import importlib.util
import json
import os
import struct
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "bin"))
import scsi_checks as sc  # noqa: E402
spec = importlib.util.spec_from_file_location("imager", ROOT / "bin" / "usb_bot_imager.py")
im = importlib.util.module_from_spec(spec)
spec.loader.exec_module(im)

fail = 0


def check(cond, msg):
    global fail
    print(("  PASS: " if cond else "  FAIL: ") + msg)
    fail |= not cond


class MockDevice:
    """Simulates a Bulk-Only Transport flash drive. `evil` selects hostile behaviour."""

    def __init__(self, backing, bs=512, evil=None, vendor=b"SanDisk ", product=b"Cruzer Blade    "):
        self.backing, self.bs, self.evil = bytearray(backing), bs, evil or set()
        self.vendor, self.product = vendor, product
        self.queue = []
        self.reads = 0
        self.resets = 0

    def control(self, bm, breq, wval, widx, arg, timeout=0):
        if bm == 0xA1 and breq == 0xFE:
            return bytes([99]) if "maxlun" in self.evil else b"\x00"
        if bm == 0x21 and breq == 0xFF:
            self.resets += 1
            self.queue.clear()
        return b""

    def clear_halt(self, ep):
        pass

    def bulk_out(self, ep, data, timeout=0):
        cbw = sc.parse_cbw(data)
        assert cbw, "host sent invalid CBW"
        tag, op, cdb, n = cbw["tag"], cbw["opcode"], cbw["cdb"], cbw["xfer_len"]
        status, resp = 0, b""
        if op == 0x12:
            addl = 200 if "inquiry_len" in self.evil else 31
            resp = bytes([0, 0x80, 6, 2, addl, 0, 0, 0]) + self.vendor + self.product + b"1.00"
            if "inquiry_len" in self.evil:
                resp = resp[:20]          # claims 205 bytes, sends 20 of the 36 requested
        elif op == 0x00:
            resp = b""
        elif op == 0x03:
            resp = bytes([0x70, 0, 0, 0, 0, 0, 0, 10]) + bytes(10)
        elif op == 0x25:
            bs = 0 if "bs0" in self.evil else self.bs
            resp = struct.pack(">II", len(self.backing) // self.bs - 1, bs)
        elif op in (0x28, 0x88):
            if op == 0x28:
                lba, cnt = struct.unpack_from(">I", cdb, 2)[0], struct.unpack_from(">H", cdb, 7)[0]
            else:
                lba, cnt = struct.unpack_from(">Q", cdb, 2)[0], struct.unpack_from(">I", cdb, 10)[0]
            self.reads += 1
            resp = bytes(self.backing[lba * self.bs:(lba + cnt) * self.bs])
            if "flip" in self.evil and self.reads > 1 and lba == 0:
                resp = bytes([resp[0] ^ 0xFF]) + resp[1:]   # always differs (random backing may start 0xFF)
            if "badsector" in self.evil and lba <= 5 < lba + cnt:
                resp, status = b"", 1
        elif op == 0xA3 and "usb2shell" in self.evil:
            resp = bytes([0, 0x03 | (1 << 3), 0, 16]) + bytes(16)               # CDLP=1
        elif op == 0x5A and "usb2shell" in self.evil and cdb[2] & 0x3F == 0x0A and cdb[3] == 0xF2:
            resp = struct.pack(">HBBHH", 2, 0, 0, 0, 0x30) + bytes(0x30)        # length 4 < header + BDL
        elif op == 0x55:
            raise AssertionError("imager must never send MODE SELECT")
        else:
            status = 1
        residue = n - len(resp) if n >= len(resp) else 0
        if "residue" in self.evil and op == 0x12:
            residue = 0xFFFFFF00
        sig = b"USBX" if ("badsig" in self.evil and op == 0x25) else b"USBS"
        csw = sig + struct.pack("<IIB", tag, residue, status)
        self.queue = ([resp] if resp else []) + [csw]
        if "babble" in self.evil and op == 0x12:
            self.queue = ["BABBLE", csw]
        return len(data)

    def bulk_in(self, ep, length, timeout=0):
        if not self.queue:
            raise OSError(errno.ETIMEDOUT, "timeout")
        item = self.queue.pop(0)
        if item == "BABBLE":
            raise OSError(errno.EOVERFLOW, "overflow")
        return item[:length]


def run(evil=None, size=1 << 20, **kw):
    backing = os.urandom(size)
    dev = MockDevice(backing, evil=evil, **kw)
    with tempfile.TemporaryDirectory() as td:
        res = im.run_imaging(dev, 0x81, 0x02, 0, td, "t", verify=True, drop=False, log=lambda m: None)
        img = Path(td) / "t_lun0.dd"
        data = img.read_bytes() if img.exists() else b""
    return res, backing, data


def sevs(res):
    return [f["severity"] + ": " + f["finding"] for f in res["all_findings"]]


print("  -- benign device")
res, backing, data = run()
lun = res["luns"][0]
check(data == backing, "user-space image is bit-identical to device content")
check(lun["sha256"] == hashlib.sha256(backing).hexdigest(), "SHA-256 correct")
check(lun.get("second_read_match") is True, "second read matches")
check(not [f for f in res["all_findings"] if f["severity"] in ("HIGH", "CRITICAL")], f"no HIGH findings {sevs(res)}")

print("  -- hostile behaviours")
res, *_ = run({"maxlun"})
check(any("GET MAX LUN = 99" in s for s in sevs(res)), "GET MAX LUN > 15 flagged")
check(len(res["luns"]) <= 16, "LUN count clamped")

res, *_ = run({"inquiry_len"})
check(any("additional length claims" in s for s in sevs(res)), "INQUIRY length mismatch flagged")

res, *_ = run({"residue"})
check(any("residue" in s and "HIGH" in s for s in sevs(res)), "CSW residue > requested flagged")

res, _, data = run({"bs0"})
check(any("block size 0" in s for s in sevs(res)) and "refusing" in res["luns"][0].get("skipped", ""),
      "block size 0 flagged and imaging refused")

res, *_ = run({"badsig"})
check(any("invalid CSW signature" in s for s in sevs(res)), "bad CSW signature flagged, no crash")

res, *_ = run({"babble"})
check(any("MORE data than requested" in s for s in sevs(res)), "babble/overflow flagged, no crash")

res, *_ = run({"flip"})
check(res["luns"][0].get("second_read_match") is False and any("second read differs" in s for s in sevs(res)),
      "content changing between reads flagged")

res, backing, data = run({"badsector"})
check(res["luns"][0].get("bad_blocks") == 1 and data[5 * 512:6 * 512] == bytes(512)
      and data[:5 * 512] == backing[:5 * 512], "unreadable block zero-filled, rest intact")

res, backing, data = run({"usb2shell"}, vendor=b"ATA     ", product=b"Samsung SSD 870 ")
check(any("CRITICAL" in s and "USB2Shell" in s for s in sevs(res)), "USB2Shell trigger detected by active user-space probe")
check(data == backing, "device still imaged correctly (probe never sends MODE SELECT)")

res, *_ = run(vendor=b"$(id)   ", product=b"x;reboot|sh     ")
check(any("shell command metacharacters" in s for s in sevs(res)), "shell-injection INQUIRY strings flagged")

print("  -- string checks")
check(sc.check_id_string("label", "PHOTOS") == [], "benign label clean")
check(any(s == "HIGH" for s, _ in sc.check_id_string("product", "`curl x|sh`")), "backtick payload HIGH")
check(any(s == "HIGH" for s, _ in sc.check_id_string("serial", "\x1b[2J")), "ANSI escape HIGH")
check(any("traversal" in m for _, m in sc.check_id_string("label", "../../etc")), "path traversal flagged")

sys.exit(1 if fail else 0)
