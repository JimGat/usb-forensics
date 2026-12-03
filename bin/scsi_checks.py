"""
scsi_checks.py - Strict validation of USB Mass-Storage (Bulk-Only Transport)
and SCSI responses coming FROM a device, plus checks on device-supplied ID
strings. Shared by usb_pcap_analyze.py (passive, from captures) and
usb_bot_imager.py (active, while imaging in user space).

Malicious storage firmware attacks the host's parser of these responses
(usb-storage / uas / SCSI mid-layer / sd / sr / partition code), or plants
shell metacharacters in identity strings that host scripts (udev RUN rules,
automounters, logging, inventory tools) later interpolate into a shell.

Every check returns a list of (severity, message). Nothing here trusts a
length field from the device.
"""
import json
import re
import struct
from pathlib import Path

CVE_USB2SHELL = "CVE-2026-98232 (USB2Shell)"

CSW_SIG = b"USBS"
CBW_SIG = b"USBC"
VALID_BLOCK_SIZES = {512, 1024, 2048, 4096}

# ------------------------------------------------------------------ strings

_HIGH_META = re.compile(r"`|\$\(|\$\{|;|\|\||&&|\||>|<|\n|\r")
_MED_META = re.compile(r"['\"\\*?!{}\[\]~]|\$[A-Za-z_]")
_CTRL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
_ANSI = re.compile(r"\x1b\[")
_FMT = re.compile(r"%[0-9.*-]*[nsxpd]")
_BIDI = re.compile("[\u202a-\u202e\u2066-\u2069\u200b-\u200f]")


def check_id_string(field, value, max_len=126):
    """Check a device-controlled identity string (USB string descriptor,
    SCSI INQUIRY vendor/product/revision, volume label, partition name)."""
    out = []
    if value is None or value == "":
        return out
    v = str(value)
    shown = v.encode("unicode_escape").decode()[:120]
    if _ANSI.search(v):
        out.append(("HIGH", f"{field} contains ANSI escape sequences (terminal/log injection): '{shown}'"))
    elif _CTRL.search(v):
        out.append(("HIGH", f"{field} contains control characters: '{shown}'"))
    if _HIGH_META.search(v):
        out.append(("HIGH", f"{field} contains shell command metacharacters - command-injection payload for "
                            f"udev/automount/inventory scripts: '{shown}'"))
    elif _MED_META.search(v):
        out.append(("MEDIUM", f"{field} contains shell-special characters: '{shown}'"))
    if _FMT.search(v):
        out.append(("MEDIUM", f"{field} contains printf format specifiers: '{shown}'"))
    if "../" in v or "..\\" in v or v.startswith("/"):
        out.append(("MEDIUM", f"{field} contains path traversal (labels become mount-point names): '{shown}'"))
    if _BIDI.search(v):
        out.append(("MEDIUM", f"{field} contains bidi/zero-width characters (display spoofing): '{shown}'"))
    if len(v) > max_len:
        out.append(("MEDIUM", f"{field} is {len(v)} chars (> {max_len}, oversized string)"))
    return out


# ------------------------------------------------------------------ CBW / CSW

def parse_cbw(b):
    """Return dict for a 31-byte CBW, or None."""
    if len(b) < 31 or b[:4] != CBW_SIG:
        return None
    tag, xfer, flags, lun, cblen = struct.unpack_from("<IIBBB", b, 4)
    cblen &= 0x1F
    cdb = bytes(b[15:15 + cblen])
    return {"tag": tag, "xfer_len": xfer, "dir_in": bool(flags & 0x80), "lun": lun & 0x0F,
            "cdb": cdb, "opcode": cdb[0] if cdb else None}


def check_csw(b, expected_tag=None, xfer_len=None, data_seen=None):
    """Validate a Command Status Wrapper. Returns (parsed|None, findings)."""
    f = []
    if len(b) != 13:
        f.append(("HIGH", f"CSW has length {len(b)} (must be 13)"))
        if len(b) < 13:
            return None, f
    if b[:4] != CSW_SIG:
        f.append(("HIGH", f"invalid CSW signature {bytes(b[:4]).hex()} (expected 55534253)"))
        return None, f
    tag, residue, status = struct.unpack_from("<IIB", b, 4)
    p = {"tag": tag, "residue": residue, "status": status}
    if expected_tag is not None and tag != expected_tag:
        f.append(("HIGH", f"CSW tag 0x{tag:08x} does not match CBW tag 0x{expected_tag:08x}"))
    if status > 2:
        f.append(("HIGH", f"CSW status {status} is not a valid value (0-2)"))
    elif status == 2:
        f.append(("MEDIUM", "CSW phase error"))
    if xfer_len is not None and residue > xfer_len:
        f.append(("HIGH", f"CSW data residue {residue} exceeds requested length {xfer_len} (integer-underflow bait)"))
    elif xfer_len is not None and data_seen is not None and status == 0 and residue not in (0, xfer_len - data_seen):
        f.append(("LOW", f"CSW residue {residue} inconsistent with {data_seen}/{xfer_len} bytes transferred"))
    return p, f


# ------------------------------------------------------------------ SCSI data

def _be16(b, o):
    return struct.unpack_from(">H", b, o)[0]


def _be32(b, o):
    return struct.unpack_from(">I", b, o)[0]


def alloc_len(cdb, xfer_len=None):
    """Allocation length the host asked for, from the CDB."""
    if not cdb:
        return xfer_len
    op = cdb[0]
    try:
        if op in (0x03, 0x1A):
            return cdb[4]
        if op == 0x12:
            return _be16(cdb, 3)
        if op in (0x5A, 0x23, 0x46, 0x4A, 0x43, 0x51):
            return _be16(cdb, 7)
        if op == 0x25:
            return 8
        if op == 0x9E:
            return _be32(cdb, 10)
        if op == 0xA0:
            return _be32(cdb, 6)
    except (struct.error, IndexError):
        pass
    return xfer_len


def check_scsi_data(cdb, data, xfer_len=None):
    """Validate the data-in phase for a command. Returns (parsed, findings)."""
    f, p = [], {}
    if not cdb:
        return p, f
    op = cdb[0]
    n = len(data)
    al = alloc_len(cdb, xfer_len)
    if xfer_len is not None and n > xfer_len:
        f.append(("HIGH", f"opcode 0x{op:02x}: device returned {n} bytes, host requested {xfer_len} (overflow)"))
    if al is not None and n > al and op not in (0x28, 0xA8, 0x88):
        f.append(("HIGH", f"opcode 0x{op:02x}: {n} bytes returned > allocation length {al}"))
    try:
        if op == 0x12 and not (cdb[1] & 1):            # standard INQUIRY
            if n < 5:
                f.append(("MEDIUM", f"INQUIRY response only {n} bytes"))
                return p, f
            claimed = data[4] + 5
            p["peripheral_type"] = data[0] & 0x1F
            p["qualifier"] = data[0] >> 5
            p["removable"] = bool(data[1] & 0x80)
            p["version"] = data[2]
            p["response_format"] = data[3] & 0x0F
            if claimed > n and (al is None or n < al):
                f.append(("MEDIUM", f"INQUIRY additional length claims {claimed} bytes but only {n} were sent"))
            if claimed > 96:
                f.append(("LOW", f"INQUIRY claims {claimed} bytes of data (typical 36-96); hosts re-request "
                                 "with the larger length"))
            if claimed < 36 and n >= 36:
                f.append(("LOW", f"INQUIRY additional length {data[4]} smaller than data sent ({n})"))
            if n >= 16 and bytes(data[8:16]) == b"ATA     ":
                p["is_ata"] = True
                f.append(("LOW", "INQUIRY vendor 'ATA' - SCSI/ATA translation (USB-SATA bridge). Linux treats it as an "
                                 f"ATA device: precondition for {CVE_USB2SHELL}"))
            if p["response_format"] not in (1, 2):
                f.append(("LOW", f"INQUIRY response data format {p['response_format']} (expected 2)"))
            if n >= 36:
                for name, sl in (("vendor", slice(8, 16)), ("product", slice(16, 32)), ("revision", slice(32, 36))):
                    raw = bytes(data[sl])
                    p[name] = raw.decode("latin-1").rstrip(" \x00")
                    if any(c < 0x20 or c > 0x7e for c in raw.rstrip(b"\x00")):
                        f.append(("MEDIUM", f"INQUIRY {name} field contains non-ASCII/control bytes {raw.hex()}"))
                    f += [(s, "INQUIRY " + m) for s, m in check_id_string(name, p[name])]
        elif op == 0x12:                                  # VPD page
            if n >= 4:
                plen = _be16(data, 2) + 4
                if plen > n and (al is None or n < al):
                    f.append(("MEDIUM", f"VPD page 0x{data[1]:02x} claims {plen} bytes, {n} sent"))
                if data[1] == 0x80 and n > 4:
                    sn = bytes(data[4:min(plen, n)]).decode("latin-1").strip()
                    p["unit_serial"] = sn
                    f += [(s, "VPD " + m) for s, m in check_id_string("unit serial", sn, 252)]
        elif op == 0x25:                                  # READ CAPACITY(10)
            if n != 8:
                f.append(("MEDIUM", f"READ CAPACITY(10) returned {n} bytes (expected 8)"))
            if n >= 8:
                last, bs = struct.unpack_from(">II", data, 0)
                p.update(last_lba=last, block_size=bs)
                f += _check_capacity(last, bs, 10)
        elif op == 0x9E and (cdb[1] & 0x1F) == 0x10:      # READ CAPACITY(16)
            if n < 12:
                f.append(("MEDIUM", f"READ CAPACITY(16) returned {n} bytes"))
            else:
                last, bs = struct.unpack_from(">QI", data, 0)
                p.update(last_lba=last, block_size=bs)
                f += _check_capacity(last, bs, 16)
        elif op == 0x03:                                  # REQUEST SENSE
            if n >= 1:
                rc = data[0] & 0x7F
                p["response_code"] = rc
                if rc in (0x70, 0x71):
                    if n >= 8:
                        total = 8 + data[7]
                        p.update(sense_key=data[2] & 0x0F, asc=data[12] if n > 12 else None,
                                 ascq=data[13] if n > 13 else None)
                        if total > n and (al is None or n < al):
                            f.append(("MEDIUM", f"sense data claims {total} bytes, {n} sent"))
                elif rc in (0x72, 0x73):
                    if n >= 8:
                        total = 8 + data[7]
                        p.update(sense_key=data[1] & 0x0F, asc=data[2], ascq=data[3])
                        if total > n and (al is None or n < al):
                            f.append(("MEDIUM", f"descriptor sense claims {total} bytes, {n} sent"))
                elif n:
                    f.append(("MEDIUM", f"REQUEST SENSE invalid response code 0x{rc:02x}"))
        elif op == 0x1A:                                  # MODE SENSE(6)
            if n >= 1 and data[0] + 1 < 4:
                f.append(("HIGH", f"MODE SENSE(6) mode data length {data[0] + 1} shorter than the 4-byte header "
                                  "(length-wrap bait)"))
            if n >= 4:
                total, bdl = data[0] + 1, data[3]
                if total > n and (al is None or n < al):
                    f.append(("MEDIUM", f"MODE SENSE(6) data length {total} > {n} sent"))
                if 4 + bdl > max(total, 4) or bdl % 8:
                    f.append(("HIGH", f"MODE SENSE(6) block descriptor length {bdl} inconsistent with data length {total}"))
                p["write_protect"] = bool(data[2] & 0x80)
        elif op == 0x5A:                                  # MODE SENSE(10)
            page, sub = cdb[2] & 0x3F, (cdb[3] if len(cdb) > 3 else 0)
            p["page"], p["subpage"] = page, sub
            if n >= 2 and _be16(data, 0) + 2 < 8:
                f.append(("HIGH", f"MODE SENSE(10) mode data length {_be16(data, 0) + 2} shorter than the 8-byte header "
                                  "(length-wrap bait)"))
            if page == 0x0A and sub == 0xF2:
                p["ata_feature_page"] = True
                total = _be16(data, 0) + 2 if n >= 2 else 0
                bdl = _be16(data, 6) if n >= 8 else 0
                need = 8 + bdl + 5
                if n < 8 or total < need or n < need or bdl > 64 - 13:
                    p["cve_2026_98232_trigger"] = True
                    f.append(("CRITICAL", f"{CVE_USB2SHELL} exploit pattern: MODE SENSE(10) ATA Feature Control page "
                                          f"(0x0A/0xF2) with mode data length {total}, block descriptor length {bdl}, "
                                          f"{n} bytes sent (needs >= {need}); unpatched Linux writes/reads out of "
                                          "bounds of a 64-byte stack buffer"))
            if n >= 8:
                total, bdl = _be16(data, 0) + 2, _be16(data, 6)
                if total > n and (al is None or n < al):
                    f.append(("MEDIUM", f"MODE SENSE(10) data length {total} > {n} sent"))
                if 8 + bdl > max(total, 8) or bdl % 8:
                    f.append(("HIGH", f"MODE SENSE(10) block descriptor length {bdl} inconsistent with data length {total}"))
                p["write_protect"] = bool(data[3] & 0x80)
        elif op == 0xA3 and len(cdb) > 2 and (cdb[1] & 0x1F) == 0x0C:   # REPORT SUPPORTED OPERATION CODES
            if (cdb[2] & 0x07) in (1, 2, 3) and n >= 2:
                cdlp = (data[1] >> 3) & 0x03
                p["cdl_advertised"] = bool(cdlp)
                if cdlp:
                    rq = cdb[3] if len(cdb) > 3 else 0
                    f.append(("HIGH", f"device advertises Command Duration Limits (CDLP={cdlp}) for opcode 0x{rq:02x}. "
                                      f"USB flash media never support CDL; precondition for {CVE_USB2SHELL}"))
        elif op == 0x23:                                  # READ FORMAT CAPACITIES
            if n >= 4:
                ll = data[3]
                if ll % 8:
                    f.append(("MEDIUM", f"READ FORMAT CAPACITIES list length {ll} not a multiple of 8"))
                if 4 + ll > n and (al is None or n < al):
                    f.append(("MEDIUM", f"READ FORMAT CAPACITIES claims {4 + ll} bytes, {n} sent"))
        elif op == 0xA0:                                  # REPORT LUNS
            if n >= 8:
                ll = _be32(data, 0)
                if ll % 8:
                    f.append(("MEDIUM", f"REPORT LUNS list length {ll} not a multiple of 8"))
                if ll > 256 * 8:
                    f.append(("HIGH", f"REPORT LUNS claims {ll // 8} LUNs"))
    except (struct.error, IndexError) as e:
        f.append(("MEDIUM", f"opcode 0x{op:02x}: truncated/malformed response ({e})"))
    return p, f


def _check_capacity(last, bs, which):
    f = []
    if bs == 0:
        f.append(("HIGH", f"READ CAPACITY({which}) block size 0 (divide-by-zero bait)"))
    elif bs not in VALID_BLOCK_SIZES:
        f.append(("HIGH" if bs > 65536 or bs & (bs - 1) else "MEDIUM",
                  f"READ CAPACITY({which}) unusual block size {bs}"))
    if which == 10 and last == 0xFFFFFFFF:
        return f  # means "use READ CAPACITY(16)"
    if bs and (last + 1) * bs > (1 << 50):
        f.append(("HIGH", f"READ CAPACITY({which}) claims {(last + 1) * bs / 1e15:.1f} PB"))
    if last == 0:
        f.append(("LOW", f"READ CAPACITY({which}) reports a single block"))
    return f


def check_max_lun(data):
    f = []
    if len(data) != 1:
        f.append(("MEDIUM", f"GET MAX LUN returned {len(data)} bytes (expected 1)"))
    if data and data[0] > 15:
        f.append(("HIGH", f"GET MAX LUN = {data[0]} (spec maximum 15)"))
    return (data[0] if data else 0), f


# ------------------------------------------------------------------ host kernel

def _ver(s):
    m = re.match(r"(\d+)\.(\d+)(?:\.(\d+))?", s)
    return tuple(int(x or 0) for x in m.groups()) if m else None


def kernel_exposure(release, db_path=None):
    """Check a kernel release string against data/kernel_vulns.json.
    Returns list of {cve, status: vulnerable|fixed|unknown, detail}."""
    db_path = Path(db_path or Path(__file__).resolve().parent.parent / "data" / "kernel_vulns.json")
    try:
        db = json.loads(db_path.read_text())
    except (OSError, ValueError):
        return []
    v = _ver(release)
    out = []
    for e in db.get("vulns", []):
        if v is None:
            out.append({"cve": e["cve"], "status": "unknown", "detail": f"cannot parse kernel '{release}'"})
            continue
        intro = _ver(e["introduced"])
        if v < intro:
            st, why = "not-affected", f"{release} predates {e['introduced']}"
        else:
            branch = f"{v[0]}.{v[1]}"
            fix = e["fixed"].get(branch)
            if fix:
                st = "fixed" if v >= _ver(fix) else "vulnerable"
                why = f"branch {branch} fixed in {fix}"
            elif v[:2] == _ver(e["fixed_mainline"])[:2] and re.search(r"-rc\d", release):
                st, why = "vulnerable", f"{release} is a release candidate of {e['fixed_mainline']} (PoC ran on an rc)"
            elif v >= _ver(e["fixed_mainline"]):
                st, why = "fixed", f"mainline fix in {e['fixed_mainline']}"
            else:
                st, why = "vulnerable", (f"branch {branch} has no listed fix (EOL?) - assume vulnerable unless your "
                                         "distribution backported it")
        out.append({"cve": e["cve"], "name": e.get("name"), "status": st, "detail": why,
                    "exposed_by": e.get("exposed_by")})
    return out
