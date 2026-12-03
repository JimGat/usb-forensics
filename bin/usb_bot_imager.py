#!/usr/bin/env python3
"""
usb_bot_imager.py - Image a USB mass-storage device ENTIRELY IN USER SPACE.

The host kernel's usb-storage / uas / SCSI mid-layer / sd / partition-table
code never touches the device: we claim the interface through usbfs
(/dev/bus/usb/BBB/DDD) and speak the Bulk-Only Transport + SCSI ourselves,
validating every response (scsi_checks.py) before using any length field.
This defeats exploits that target the host SCSI/USB-storage stack, and the
kernel never parses a hostile partition table either.

Defence in depth:
  * memory-safe parser, every device-supplied length bounded;
  * after opening the device and output files the process drops to
    nobody/nogroup with NO_NEW_PRIVS and RLIMIT_NPROC=0 (no fork/exec);
  * malformed responses -> BOT reset recovery, findings recorded, never trusted;
  * output: raw image per LUN + SHA-256/MD5, optional second full read.

Prerequisite (usb_triage.py does this): the device is authorized and its
mass-storage interface authorized but NOT bound to any kernel driver.

Standalone:
  sudo python3 bin/usb_bot_imager.py --bus 3 --dev 7 --interface 0 --out-dir ./evidence --prefix CASE1
Prints a JSON result on stdout; progress on stderr.
"""
import argparse
import ctypes
import errno
import hashlib
import json
import os
import struct
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import scsi_checks as sc  # noqa: E402

# ------------------------------------------------------------------ usbfs


class _Ctrl(ctypes.Structure):
    _fields_ = [("bRequestType", ctypes.c_uint8), ("bRequest", ctypes.c_uint8), ("wValue", ctypes.c_uint16),
                ("wIndex", ctypes.c_uint16), ("wLength", ctypes.c_uint16), ("timeout", ctypes.c_uint32),
                ("data", ctypes.c_void_p)]


class _Bulk(ctypes.Structure):
    _fields_ = [("ep", ctypes.c_uint), ("len", ctypes.c_uint), ("timeout", ctypes.c_uint), ("data", ctypes.c_void_p)]


class _SetIf(ctypes.Structure):
    _fields_ = [("interface", ctypes.c_uint), ("altsetting", ctypes.c_uint)]


class _GetDrv(ctypes.Structure):
    _fields_ = [("interface", ctypes.c_uint), ("driver", ctypes.c_char * 256)]


def _IOC(d, nr, size):
    return (d << 30) | (size << 16) | (ord("U") << 8) | nr


USBDEVFS_CONTROL = _IOC(3, 0, ctypes.sizeof(_Ctrl))
USBDEVFS_BULK = _IOC(3, 2, ctypes.sizeof(_Bulk))
USBDEVFS_SETINTERFACE = _IOC(2, 4, ctypes.sizeof(_SetIf))
USBDEVFS_GETDRIVER = _IOC(1, 8, ctypes.sizeof(_GetDrv))
USBDEVFS_CLAIMINTERFACE = _IOC(2, 15, ctypes.sizeof(ctypes.c_uint))
USBDEVFS_RELEASEINTERFACE = _IOC(2, 16, ctypes.sizeof(ctypes.c_uint))
USBDEVFS_CLEAR_HALT = _IOC(2, 21, ctypes.sizeof(ctypes.c_uint))

_libc = ctypes.CDLL(None, use_errno=True)
_libc.ioctl.argtypes = [ctypes.c_int, ctypes.c_ulong, ctypes.c_void_p]


def _ioctl(fd, req, obj):
    r = _libc.ioctl(fd, req, ctypes.byref(obj))
    if r < 0:
        e = ctypes.get_errno()
        raise OSError(e, os.strerror(e))
    return r


class UsbfsTransport:
    """Thin usbfs wrapper. Any transport with the same 5 methods works (tests use a mock)."""

    def __init__(self, bus, dev, interface, alt=None):
        self.path = f"/dev/bus/usb/{int(bus):03d}/{int(dev):03d}"
        self.fd = os.open(self.path, os.O_RDWR)
        self.interface = interface
        gd = _GetDrv(interface=interface)
        try:
            _ioctl(self.fd, USBDEVFS_GETDRIVER, gd)
            raise RuntimeError(f"interface {interface} is bound to kernel driver '{gd.driver.decode()}' - "
                               "refusing (the host SCSI stack would already be exposed)")
        except OSError as e:
            if e.errno != errno.ENODATA:
                raise
        _ioctl(self.fd, USBDEVFS_CLAIMINTERFACE, ctypes.c_uint(interface))
        if alt is not None:
            _ioctl(self.fd, USBDEVFS_SETINTERFACE, _SetIf(interface=interface, altsetting=alt))

    def bulk_out(self, ep, data, timeout=10000):
        buf = ctypes.create_string_buffer(bytes(data), len(data))
        return _ioctl(self.fd, USBDEVFS_BULK, _Bulk(ep=ep, len=len(data), timeout=timeout,
                                                    data=ctypes.cast(buf, ctypes.c_void_p)))

    def bulk_in(self, ep, length, timeout=20000):
        buf = ctypes.create_string_buffer(length)
        n = _ioctl(self.fd, USBDEVFS_BULK, _Bulk(ep=ep | 0x80, len=length, timeout=timeout,
                                                 data=ctypes.cast(buf, ctypes.c_void_p)))
        return buf.raw[:n]

    def control(self, bm, breq, wval, widx, length_or_data, timeout=5000):
        if bm & 0x80:
            buf = ctypes.create_string_buffer(length_or_data)
            n = _ioctl(self.fd, USBDEVFS_CONTROL, _Ctrl(bm, breq, wval, widx, length_or_data, timeout,
                                                        ctypes.cast(buf, ctypes.c_void_p)))
            return buf.raw[:n]
        d = bytes(length_or_data or b"")
        buf = ctypes.create_string_buffer(d, max(len(d), 1))
        _ioctl(self.fd, USBDEVFS_CONTROL, _Ctrl(bm, breq, wval, widx, len(d), timeout,
                                                ctypes.cast(buf, ctypes.c_void_p)))
        return b""

    def clear_halt(self, ep):
        try:
            _ioctl(self.fd, USBDEVFS_CLEAR_HALT, ctypes.c_uint(ep))
        except OSError:
            pass

    def close(self):
        try:
            _ioctl(self.fd, USBDEVFS_RELEASEINTERFACE, ctypes.c_uint(self.interface))
        except OSError:
            pass
        os.close(self.fd)


# ------------------------------------------------------------------ BOT


class BOTError(Exception):
    pass


class BOT:
    MAX_FINDINGS = 500

    def __init__(self, tr, ep_in, ep_out, interface, log=lambda m: None):
        self.tr, self.ep_in, self.ep_out, self.iface = tr, ep_in & 0x0F, ep_out & 0x0F, interface
        self.tag = 0x5546_0000
        self.findings = []
        self.log = log
        self.resets = 0

    def note(self, sev, msg, cdb=None):
        if len(self.findings) < self.MAX_FINDINGS:
            self.findings.append({"severity": sev, "finding": msg, "cdb": cdb.hex() if cdb else None})
            self.log(f"[{sev}] {msg}")

    def reset_recovery(self):
        self.resets += 1
        try:
            self.tr.control(0x21, 0xFF, 0, self.iface, b"")       # Bulk-Only Mass Storage Reset
        except OSError:
            pass
        self.tr.clear_halt(self.ep_in | 0x80)
        self.tr.clear_halt(self.ep_out)
        if self.resets > 50:
            raise BOTError("too many reset recoveries - device unstable or hostile; aborting")

    def get_max_lun(self):
        try:
            d = self.tr.control(0xA1, 0xFE, 0, self.iface, 1)
        except OSError as e:          # STALL is legal: single LUN
            return 0
        v, f = sc.check_max_lun(d)
        for s, m in f:
            self.note(s, m)
        return min(v, 15)

    def command(self, cdb, length, dir_in=True, lun=0, timeout=20000):
        """Run one SCSI command. Returns (data, status). Raises BOTError on transport corruption."""
        self.tag = (self.tag + 1) & 0xFFFFFFFF
        cbw = sc.CBW_SIG + struct.pack("<IIBBB", self.tag, length, 0x80 if dir_in else 0, lun, len(cdb)) \
            + bytes(cdb).ljust(16, b"\x00")
        try:
            self.tr.bulk_out(self.ep_out, cbw)
        except OSError as e:
            self.reset_recovery()
            raise BOTError(f"CBW rejected: {e}")
        data, csw = b"", None
        if length and dir_in:
            try:
                data = self.tr.bulk_in(self.ep_in, length, timeout)
            except OSError as e:
                if e.errno == errno.EPIPE:
                    self.tr.clear_halt(self.ep_in | 0x80)
                elif e.errno == errno.EOVERFLOW:
                    self.note("HIGH", f"device sent MORE data than requested ({length}) - babble/overflow "
                                      f"(opcode 0x{cdb[0]:02x})", cdb)
                    self.reset_recovery()
                    raise BOTError("overflow")
                else:
                    self.reset_recovery()
                    raise BOTError(f"data phase: {e}")
            if len(data) == 13 and data[:4] == sc.CSW_SIG and struct.unpack_from("<I", data, 4)[0] == self.tag:
                csw, data = data, b""          # device skipped the data phase
            elif len(data) > length:
                self.note("HIGH", f"{len(data)} bytes returned for {length}-byte request", cdb)
                data = data[:length]
        if csw is None:
            for attempt in (1, 2):
                try:
                    csw = self.tr.bulk_in(self.ep_in, 13, 10000)
                    break
                except OSError as e:
                    if e.errno == errno.EPIPE and attempt == 1:
                        self.tr.clear_halt(self.ep_in | 0x80)
                        continue
                    if e.errno == errno.EOVERFLOW:
                        self.note("HIGH", "CSW longer than 13 bytes (overflow)", cdb)
                    self.reset_recovery()
                    raise BOTError(f"CSW read failed: {e}")
        p, f = sc.check_csw(csw, self.tag, length, len(data))
        for s, m in f:
            self.note(s, f"{m} (opcode 0x{cdb[0]:02x})", cdb)
        if p is None or p["tag"] != self.tag or p["status"] > 2:
            self.reset_recovery()
            raise BOTError("invalid CSW")
        if p["status"] == 2:
            self.reset_recovery()
            raise BOTError("phase error")
        if dir_in and length and data:
            _, f = sc.check_scsi_data(cdb, data, length)
            for s, m in f:
                self.note(s, m, cdb)
        return data, p["status"]

    # convenience
    def inquiry(self, lun):
        cdb = bytes([0x12, 0, 0, 0, 36, 0])
        d, st = self.command(cdb, 36, lun=lun)
        p, _ = sc.check_scsi_data(cdb, d, 36)
        return p if st == 0 else {}

    def request_sense(self, lun):
        cdb = bytes([0x03, 0, 0, 0, 18, 0])
        try:
            d, st = self.command(cdb, 18, lun=lun)
        except BOTError:
            return {}
        p, _ = sc.check_scsi_data(cdb, d, 18)
        return p

    def test_unit_ready(self, lun):
        _, st = self.command(bytes(6), 0, dir_in=False, lun=lun)
        return st == 0

    def read_capacity(self, lun):
        cdb = bytes([0x25] + [0] * 9)
        d, st = self.command(cdb, 8, lun=lun)
        if st != 0 or len(d) < 8:
            return None, None
        last, bs = struct.unpack(">II", d[:8])
        if last == 0xFFFFFFFF:
            cdb = bytes([0x9E, 0x10] + [0] * 8 + list(struct.pack(">I", 32)) + [0, 0])
            d, st = self.command(cdb, 32, lun=lun)
            if st != 0 or len(d) < 12:
                return None, None
            last, bs = struct.unpack_from(">QI", d, 0)
        return last, bs

    def probe_host_stack_exploits(self, lun, inq):
        """Ask the questions the Linux SCSI scan asks, so exploit responses aimed at
        the kernel are seen and validated HERE instead. Never sends MODE SELECT."""
        seen = {"is_ata": bool(inq.get("is_ata"))}
        # CVE-2026-98232 precondition: CDL advertised for READ(16)/WRITE(16)
        for opc in (0x88, 0x8A):
            cdb = bytes([0xA3, 0x0C, 0x01, opc, 0, 0, 0, 0, 0, 0x20, 0, 0])
            try:
                d, st = self.command(cdb, 32, lun=lun)
                if st == 0 and d:
                    p, _ = sc.check_scsi_data(cdb, d, 32)
                    seen["cdl_advertised"] = seen.get("cdl_advertised") or p.get("cdl_advertised", False)
            except BOTError:
                pass
        # the trigger: MODE SENSE(10) ATA Feature Control page 0x0A/0xF2 into 64 bytes
        cdb = bytes([0x5A, 0x08, 0x0A, 0xF2, 0, 0, 0, 0, 64, 0])
        try:
            d, st = self.command(cdb, 64, lun=lun)
            if st == 0 and d:
                p, _ = sc.check_scsi_data(cdb, d, 64)
                seen["trigger"] = bool(p.get("cve_2026_98232_trigger"))
        except BOTError:
            pass
        if seen.get("trigger"):
            self.note("CRITICAL", f"{sc.CVE_USB2SHELL}: device returns the exploit MODE SENSE response "
                                  f"(ATA={seen['is_ata']}, CDL advertised={seen.get('cdl_advertised', False)}). "
                                  "Do NOT attach it to an unpatched Linux host.")
        elif seen.get("cdl_advertised") and seen["is_ata"]:
            self.note("HIGH", f"{sc.CVE_USB2SHELL} preconditions present (ATA + CDL) but no malformed reply seen")
        return seen

    def read(self, lun, lba, count, bs):
        if lba + count <= 0xFFFFFFFF and count <= 0xFFFF:
            cdb = struct.pack(">BBIBHB", 0x28, 0, lba, 0, count, 0)
        else:
            cdb = struct.pack(">BBQIBB", 0x88, 0, lba, count, 0, 0)
        d, st = self.command(cdb, count * bs, lun=lun, timeout=30000)
        if st != 0 or len(d) != count * bs:
            raise BOTError(f"read lba {lba}+{count}: status {st}, {len(d)} bytes")
        return d


# ------------------------------------------------------------------ imaging


def drop_privileges(log):
    if os.geteuid() != 0:
        return False
    import pwd
    import grp
    import resource
    try:
        uid = pwd.getpwnam("nobody").pw_uid
        try:
            gid = grp.getgrnam("nogroup").gr_gid
        except KeyError:
            gid = grp.getgrnam("nobody").gr_gid
        os.setgroups([])
        os.setgid(gid)
        os.setuid(uid)
        try:
            _libc.prctl(38, 1, 0, 0, 0)  # PR_SET_NO_NEW_PRIVS
        except Exception:
            pass
        resource.setrlimit(resource.RLIMIT_NPROC, (0, 0))
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
        log(f"dropped privileges to uid={uid} gid={gid}, NO_NEW_PRIVS, no fork")
        return True
    except Exception as e:
        log(f"WARNING: could not drop privileges: {e}")
        return False


def image_lun(bot, lun, out_f, log, chunk_bytes=122880, verify=True, max_bad=100000, size_limit=None, probe=True):
    r = {"lun": lun, "findings_start": len(bot.findings)}
    inq = bot.inquiry(lun)
    r["inquiry"] = {k: v for k, v in inq.items() if k in ("vendor", "product", "revision", "peripheral_type", "removable", "is_ata")}
    log(f"LUN {lun}: INQUIRY {r['inquiry']}")
    if probe:
        r["host_exploit_probe"] = bot.probe_host_stack_exploits(lun, inq)
    if inq.get("peripheral_type", 0) not in (0x00, 0x05, 0x07, 0x0E):
        bot.note("MEDIUM", f"LUN {lun} peripheral type 0x{inq.get('peripheral_type', 0):02x} - not a disk; skipping")
        r["skipped"] = "not a disk"
        return r
    ready = False
    for _ in range(30):
        try:
            if bot.test_unit_ready(lun):
                ready = True
                break
        except BOTError:
            pass
        s = bot.request_sense(lun)
        if s.get("sense_key") == 2 and s.get("asc") == 0x3A:
            r["skipped"] = "no medium"
            log(f"LUN {lun}: no medium")
            return r
        time.sleep(1)
    if not ready:
        r["skipped"] = "never became ready"
        return r
    last, bs = bot.read_capacity(lun)
    if last is None:
        r["skipped"] = "READ CAPACITY failed"
        return r
    if bs not in sc.VALID_BLOCK_SIZES:
        r["skipped"] = f"refusing hostile/unsupported block size {bs}"
        return r
    blocks = last + 1
    size = blocks * bs
    if size_limit and size > size_limit:
        r["skipped"] = f"capacity {size} exceeds free space {size_limit}"
        return r
    r.update(block_size=bs, blocks=blocks, size_bytes=size)
    log(f"LUN {lun}: {blocks} x {bs} = {size / 1e9:.2f} GB")
    per = max(1, chunk_bytes // bs)
    sha, md5 = hashlib.sha256(), hashlib.md5()
    bad, lba, t0 = [], 0, time.time()
    zero = b"\x00" * bs
    while lba < blocks:
        n = min(per, blocks - lba)
        try:
            buf = bot.read(lun, lba, n, bs)
        except BOTError:
            parts = []
            for b in range(lba, lba + n):
                try:
                    parts.append(bot.read(lun, b, 1, bs))
                except BOTError:
                    parts.append(zero)
                    bad.append(b)
                    if len(bad) > max_bad:
                        raise BOTError("too many unreadable blocks")
            buf = b"".join(parts)
        out_f.write(buf)
        sha.update(buf)
        md5.update(buf)
        lba += n
        if lba % (max(1, (64 << 20) // bs)) < per or lba == blocks:
            rate = lba * bs / max(time.time() - t0, 0.001) / 1e6
            print(f"\r   LUN {lun}: {lba / blocks * 100:5.1f}%  {rate:.1f} MB/s", end="", file=sys.stderr, flush=True)
    print(file=sys.stderr)
    out_f.flush()
    r.update(sha256=sha.hexdigest(), md5=md5.hexdigest(), bad_blocks=len(bad), bad_block_list=bad[:1000],
             seconds=round(time.time() - t0, 1))
    if verify:
        log(f"LUN {lun}: second full read for consistency")
        h2, lba = hashlib.sha256(), 0
        while lba < blocks:
            n = min(per, blocks - lba)
            try:
                buf = bot.read(lun, lba, n, bs)
            except BOTError:
                buf = b"".join(_safe_read1(bot, lun, b, bs, zero) for b in range(lba, lba + n))
            h2.update(buf)
            lba += n
        r["second_read_sha256"] = h2.hexdigest()
        r["second_read_match"] = r["second_read_sha256"] == r["sha256"]
        if not r["second_read_match"] and not bad:
            bot.note("HIGH", f"LUN {lun}: second read differs from first - content not stable "
                             "(firmware serving different data per read, or failing flash)")
    return r


def _safe_read1(bot, lun, b, bs, zero):
    try:
        return bot.read(lun, b, 1, bs)
    except BOTError:
        return zero


def run_imaging(transport, ep_in, ep_out, interface, out_dir, prefix, verify=True, drop=True, log=None,
                max_luns=16, free_bytes=None):
    log = log or (lambda m: print(f"[imager] {m}", file=sys.stderr, flush=True))
    bot = BOT(transport, ep_in, ep_out, interface, log)
    result = {"mode": "userspace-bot", "luns": [], "privileges_dropped": False}
    max_lun = bot.get_max_lun()
    result["max_lun"] = max_lun
    out_dir = Path(out_dir)
    files = {}
    for lun in range(min(max_lun + 1, max_luns)):
        p = out_dir / f"{prefix}_lun{lun}.dd"
        files[lun] = (p, open(p, "wb"))
    result["privileges_dropped"] = drop_privileges(log) if drop else False
    try:
        for lun, (p, f) in files.items():
            try:
                r = image_lun(bot, lun, f, log, verify=verify, size_limit=free_bytes)
            except BOTError as e:
                r = {"lun": lun, "error": str(e)}
                log(f"LUN {lun}: aborted: {e}")
            r["image"] = str(p)
            r["findings"] = bot.findings[r.pop("findings_start", 0):] if "findings_start" in r else []
            result["luns"].append(r)
            f.close()
    finally:
        for _, f in files.values():
            if not f.closed:
                f.close()
    result["all_findings"] = bot.findings
    result["reset_recoveries"] = bot.resets
    return result


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--bus", type=int, required=True)
    ap.add_argument("--dev", type=int, required=True, help="device number (devnum)")
    ap.add_argument("--interface", type=int, required=True)
    ap.add_argument("--alt", type=int, default=None, help="alternate setting with BOT protocol 0x50")
    ap.add_argument("--ep-in", type=lambda x: int(x, 0), required=True)
    ap.add_argument("--ep-out", type=lambda x: int(x, 0), required=True)
    ap.add_argument("--out-dir", required=True)
    ap.add_argument("--prefix", default="image")
    ap.add_argument("--no-verify-pass", dest="verify", action="store_false")
    ap.add_argument("--no-drop-privs", dest="drop", action="store_false")
    a = ap.parse_args()
    import shutil
    free = shutil.disk_usage(a.out_dir).free
    tr = UsbfsTransport(a.bus, a.dev, a.interface, a.alt)
    try:
        res = run_imaging(tr, a.ep_in, a.ep_out, a.interface, a.out_dir, a.prefix, a.verify, a.drop, free_bytes=free)
    finally:
        tr.close()
    print(json.dumps(res, default=str))


if __name__ == "__main__":
    main()
