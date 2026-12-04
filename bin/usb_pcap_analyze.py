#!/usr/bin/env python3
"""
usb_pcap_analyze.py - Analyze a Linux usbmon capture (pcap/pcapng) for signs of
malicious USB behaviour. Works on captures from usb_triage.py, from Wireshark,
or from a sacrificial VM host doing USB pass-through (best way to SEE an
injection payload without it landing on your machine).

Detects / reports:
  * Enumeration timeline: every SET_ADDRESS (= one enumeration) and the
    VID:PID/strings/interface classes the device reported each time.
    More than one enumeration, or changing identities  ->  re-enumeration /
    MODE SWITCH (e.g. storage -> keyboard after N seconds).
  * SET_CONFIGURATION time vs first HID input  ->  payload delay.
  * HID keyboard reports decoded to text (US layout), typing speed and
    timing regularity (machine vs human), suspicious hotkeys (Win+R,
    Ctrl+Alt+T, Alt+F2, UAC Alt+Y ...), suspicious commands.
  * Lock-key / LED feedback games (OS fingerprinting, Ducky "keystroke
    reflection" data exfiltration via Caps/Num/Scroll LED SET_REPORTs).
  * Mass storage: SCSI commands from CBWs (eject / START STOP UNIT = classic
    mode-switch trigger, vendor-specific opcodes, unexpected WRITEs),
    INQUIRY identity (virtual CD-ROM, vendor/product strings).
  * Error / stall / disconnect statuses per device.

Usage: usb_pcap_analyze.py capture.pcapng [--bus 1] [--addr 5,6] [--out DIR]
"""
import argparse
import csv
import json
import re
import shutil
import statistics
import subprocess
import sys
from collections import defaultdict, Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import scsi_checks as sc  # noqa: E402

FIELDS = ["frame.number", "frame.time_epoch", "frame.time_relative", "usb.bus_id", "usb.device_address",
          "usb.endpoint_address", "usb.transfer_type", "usb.urb_type", "usb.urb_status",
          "usb.bmRequestType", "usb.setup.bRequest", "usb.setup.wValue", "usb.setup.wIndex",
          "usb.bDescriptorType", "usb.idVendor", "usb.idProduct", "usb.bInterfaceClass",
          "usb.bInterfaceSubClass", "usb.bInterfaceProtocol", "usb.bString", "usb.data_len",
          "usb.capdata", "usbhid.data", "usb.data_fragment", "usb.control.Response"]
# NB: usb.data_len = actual URB length; usb.capdata may be truncated by snaplen

# HID keyboard usage IDs -> (normal, shifted) for US layout
KEYMAP = {}
for i, c in enumerate("abcdefghijklmnopqrstuvwxyz"):
    KEYMAP[0x04 + i] = (c, c.upper())
for i, (a, b) in enumerate(zip("1234567890", "!@#$%^&*()")):
    KEYMAP[0x1E + i] = (a, b)
KEYMAP.update({0x28: ("\n", "\n"), 0x29: ("[ESC]", "[ESC]"), 0x2A: ("[BKSP]", "[BKSP]"), 0x2B: ("\t", "\t"),
               0x2C: (" ", " "), 0x2D: ("-", "_"), 0x2E: ("=", "+"), 0x2F: ("[", "{"), 0x30: ("]", "}"),
               0x31: ("\\", "|"), 0x32: ("#", "~"), 0x33: (";", ":"), 0x34: ("'", '"'), 0x35: ("`", "~"),
               0x36: (",", "<"), 0x37: (".", ">"), 0x38: ("/", "?"), 0x39: ("[CAPSLOCK]", "[CAPSLOCK]"),
               0x46: ("[PRTSC]",) * 2, 0x47: ("[SCROLLLOCK]",) * 2, 0x48: ("[PAUSE]",) * 2,
               0x49: ("[INS]",) * 2, 0x4A: ("[HOME]",) * 2, 0x4B: ("[PGUP]",) * 2, 0x4C: ("[DEL]",) * 2,
               0x4D: ("[END]",) * 2, 0x4E: ("[PGDN]",) * 2, 0x4F: ("[RIGHT]",) * 2, 0x50: ("[LEFT]",) * 2,
               0x51: ("[DOWN]",) * 2, 0x52: ("[UP]",) * 2, 0x53: ("[NUMLOCK]",) * 2, 0x65: ("[MENU]",) * 2})
for i in range(12):
    KEYMAP[0x3A + i] = (f"[F{i + 1}]",) * 2
for i, c in enumerate("/*-+\n1234567890."):
    KEYMAP[0x54 + i] = (c, c)
LOCK_KEYS = {0x39: "caps", 0x53: "num", 0x47: "scroll"}
MODS = ["LCTRL", "LSHIFT", "LALT", "LGUI", "RCTRL", "RSHIFT", "RALT", "RGUI"]

SCSI = {0x00: "TEST UNIT READY", 0x03: "REQUEST SENSE", 0x04: "FORMAT UNIT", 0x12: "INQUIRY",
        0x15: "MODE SELECT(6)", 0x1A: "MODE SENSE(6)", 0x1B: "START STOP UNIT", 0x1E: "PREVENT ALLOW MEDIUM REMOVAL",
        0x23: "READ FORMAT CAPACITIES", 0x25: "READ CAPACITY(10)", 0x28: "READ(10)", 0x2A: "WRITE(10)",
        0x2F: "VERIFY(10)", 0x35: "SYNCHRONIZE CACHE", 0x3B: "WRITE BUFFER", 0x3C: "READ BUFFER",
        0x43: "READ TOC", 0x46: "GET CONFIGURATION", 0x4A: "GET EVENT STATUS", 0x51: "READ DISC INFO",
        0x55: "MODE SELECT(10)", 0x5A: "MODE SENSE(10)", 0x88: "READ(16)", 0x8A: "WRITE(16)",
        0x9E: "SERVICE ACTION IN(16)/READ CAPACITY(16)", 0xA0: "REPORT LUNS", 0xA1: "ATA PASS-THROUGH(12)",
        0x85: "ATA PASS-THROUGH(16)", 0xA8: "READ(12)", 0xAA: "WRITE(12)"}
WRITE_OPS = {0x04, 0x0A, 0x2A, 0x2E, 0x3B, 0x55, 0x15, 0x8A, 0xAA}
PDT = {0x00: "direct-access disk", 0x05: "CD/DVD-ROM", 0x07: "optical memory", 0x0E: "simplified disk", 0x1F: "unknown"}

SUSPICIOUS_TEXT = [r"powershell", r"\bpwsh\b", r"\bcmd(\.exe)?\b", r"\biex\b", r"invoke-(expression|webrequest|restmethod)",
                   r"downloadstring|downloadfile", r"\bcurl\b", r"\bwget\b", r"bash -i", r"/dev/tcp/", r"\bnc(at)? ",
                   r"certutil", r"bitsadmin", r"mshta", r"regsvr32", r"rundll32", r"-enc(odedcommand)?\b",
                   r"-w(indowstyle)? h(idden)?", r"frombase64string", r"set-mppreference", r"add-mppreference",
                   r"reg add", r"schtasks", r"net user", r"vssadmin", r"wmic", r"osascript", r"chmod \+x",
                   r"https?://", r"\\\\[a-z0-9.-]+\\"]

URL_RE = re.compile(r"(?i)\b(?:https?|ftp)://[^\s\"'<>]+")


def defang(url):
    url = re.sub(r"(?i)^http", "hxxp", url).replace("ftp://", "fxp://")
    m = re.match(r"(?i)^([a-z]+://)([^/:?#]+)(.*)$", url)
    return m.group(1) + m.group(2).replace(".", "[.]") + m.group(3) if m else url.replace(".", "[.]")


def hexbytes(s):
    s = (s or "").replace(":", "").split("|")[0]
    try:
        return bytes.fromhex(s)
    except ValueError:
        return b""


def ival(s, default=None):
    if s is None or s == "":
        return default
    s = s.split("|")[0].strip().strip("'")
    try:
        return int(s, 0)
    except ValueError:
        if len(s) == 1:
            return ord(s)
        return default


def run_tshark(pcap):
    if not shutil.which("tshark"):
        sys.exit("tshark is required (apt install tshark)")
    # usbms/usbhid dissectors are disabled so CBWs, HID reports and SET_REPORT
    # payloads stay available as raw bytes (usb.capdata / usb.data_fragment).
    cmd = ["tshark", "-r", str(pcap), "--disable-protocol", "usbms,usbhid", "-T", "fields", "-E", "separator=\t", "-E", "occurrence=a",
           "-E", "aggregator=|", "-E", "quote=n"]
    for f in FIELDS:
        cmd += ["-e", f]
    p = subprocess.run(cmd, capture_output=True, text=True, errors="replace")
    if p.returncode != 0 and not p.stdout:
        sys.exit("tshark failed: " + p.stderr[:2000])
    for line in p.stdout.splitlines():
        parts = line.split("\t")
        parts += [""] * (len(FIELDS) - len(parts))
        yield dict(zip(FIELDS, parts))


def urb_kind(r):
    v = r["usb.urb_type"].strip("'")
    return {"83": "S", "67": "C", "69": "E"}.get(v, v[:1])


class Analyzer:
    def __init__(self, buses=None, addrs=None):
        self.buses, self.addrs = buses, addrs
        self.devices = defaultdict(lambda: {"identities": [], "strings": set(), "classes": set(),
                                            "set_config_t": [], "errors": Counter(), "first_t": None,
                                            "last_t": None, "frames": 0})
        self.enumerations = []        # SET_ADDRESS events
        self.timeline = []
        self.hid_reports = defaultdict(list)    # (bus,addr,ep) -> [(t, bytes)]
        self.led_reports = defaultdict(list)    # (bus,addr) -> [(t, value)]
        self.hid_requests = Counter()
        self.scsi = defaultdict(Counter)
        self.scsi_events = []
        self.inquiry = {}
        self.last_cbw = {}
        self.pending_setreport = {}
        self.pending_maxlun = {}
        self.vendor_ctrl = Counter()
        self.msc_state = {}           # (bus,addr) -> outstanding BOT command
        self.msc_findings = []
        self.msc_counts = Counter()
        self.cve = defaultdict(dict)  # (bus,addr) -> USB2Shell exploit-chain stages seen

    def keep(self, bus, addr):
        if self.buses and bus not in self.buses:
            return False
        if self.addrs and addr not in self.addrs | {0}:
            return False
        return True

    def ev(self, t, kind, bus, addr, detail):
        self.timeline.append({"t": t, "event": kind, "bus": bus, "addr": addr, "detail": detail})

    def feed(self, r):
        bus, addr = ival(r["usb.bus_id"]), ival(r["usb.device_address"])
        if bus is None or addr is None or not self.keep(bus, addr):
            return
        try:
            t = float(r["frame.time_relative"] or 0)
        except ValueError:
            m = re.match(r"[\d.]+", r["frame.time_relative"])
            t = float(m.group(0).rstrip(".")) if m else 0.0
        d = self.devices[(bus, addr)]
        d["frames"] += 1
        d["first_t"] = t if d["first_t"] is None else d["first_t"]
        d["last_t"] = t
        kind = urb_kind(r)
        status = ival(r["usb.urb_status"], 0)
        ttype = ival(r["usb.transfer_type"])
        ep = ival(r["usb.endpoint_address"], 0)
        breq, bmreq = ival(r["usb.setup.bRequest"]), ival(r["usb.bmRequestType"])
        wval = ival(r["usb.setup.wValue"], 0)
        data = (hexbytes(r["usb.capdata"]) or hexbytes(r["usbhid.data"]) or hexbytes(r["usb.data_fragment"])
                or hexbytes(r["usb.control.Response"]))

        if kind == "C" and status not in (0, -115, -2, -104):
            d["errors"][status] += 1

        # ---- control SUBMITs
        if kind == "S" and ttype == 2 and breq is not None and bmreq is not None:
            if bmreq == 0x00 and breq == 5:
                # tshark puts the NEW address in a second usb.device_address occurrence
                addrs = [ival(x) for x in r["usb.device_address"].split("|") if x]
                wval = addrs[-1] if len(addrs) > 1 else wval
                self.enumerations.append({"t": t, "bus": bus, "new_addr": wval})
                self.ev(t, "SET_ADDRESS (enumeration)", bus, addr, f"-> address {wval}")
            elif bmreq == 0x00 and breq == 9:
                d["set_config_t"].append(t)
                self.ev(t, "SET_CONFIGURATION", bus, addr, f"config {wval}")
            elif bmreq == 0x21:
                name = {0x09: "SET_REPORT", 0x0A: "SET_IDLE", 0x0B: "SET_PROTOCOL"}.get(breq, f"HID req 0x{breq:02x}")
                self.hid_requests[(bus, addr, name)] += 1
                if breq == 0x09 and (wval >> 8) == 0x02:
                    if data:
                        self.led_reports[(bus, addr)].append((t, data[-1]))
                    else:
                        self.pending_setreport[(bus, addr)] = t
            elif bmreq == 0xA1 and breq == 0xFE:
                self.pending_maxlun[(bus, addr)] = t
            elif (bmreq & 0x60) == 0x40:
                self.vendor_ctrl[(bus, addr, f"bmRequestType=0x{bmreq:02x} bRequest=0x{breq:02x}")] += 1
            elif bmreq == 0x00 and breq == 3:
                self.ev(t, "SET_FEATURE", bus, addr, f"feature {wval}")

        # ---- descriptor responses
        if kind == "C" and ttype == 2:
            vid, pid = ival(r["usb.idVendor"]), ival(r["usb.idProduct"])
            if vid is not None and pid is not None and addr != 0:
                ident = f"{vid:04x}:{pid:04x}"
                if not d["identities"] or d["identities"][-1][1] != ident:
                    d["identities"].append((t, ident))
                    self.ev(t, "DEVICE DESCRIPTOR", bus, addr, ident)
            dtypes = {ival(x) for x in r["usb.bDescriptorType"].split("|") if x}
            if r["usb.bInterfaceClass"] and 0x02 in dtypes:
                cls = [ival(x) for x in r["usb.bInterfaceClass"].split("|")]
                sub = [ival(x) for x in r["usb.bInterfaceSubClass"].split("|")]
                pro = [ival(x) for x in r["usb.bInterfaceProtocol"].split("|")]
                for c, s, p in zip(cls, sub + [None] * 9, pro + [None] * 9):
                    if c is not None:
                        d["classes"].add((c, s, p))
            if r["usb.bString"]:
                for s in r["usb.bString"].split("|"):
                    if s.strip():
                        d["strings"].add(s.strip())
            if self.pending_setreport.pop((bus, addr), None) is not None and data:
                self.led_reports[(bus, addr)].append((t, data[-1]))
            if self.pending_maxlun.pop((bus, addr), None) is not None and status == 0:
                v, f = sc.check_max_lun(data)
                self.ev(t, "GET MAX LUN", bus, addr, str(v))
                for sev, m in f:
                    self.msc_note(t, bus, addr, sev, m)

        # ---- interrupt IN data (HID)
        if kind == "C" and ttype == 1 and (ep & 0x80) and data and status == 0:
            self.hid_reports[(bus, addr, ep)].append((t, data))

        # ---- bulk: mass storage Bulk-Only Transport (CBW -> data -> CSW)
        if ttype == 3:
            self.feed_bulk(t, bus, addr, ep, kind, status, data, ival(r["usb.data_len"], len(data)) or 0)

    def msc_note(self, t, bus, addr, sev, msg):
        key = (bus, addr, re.sub(r"\d+", "#", msg)[:80])
        self.msc_counts[key] += 1
        if self.msc_counts[key] <= 3:
            self.msc_findings.append({"t": t, "bus": bus, "addr": addr, "severity": sev, "finding": msg})

    def feed_bulk(self, t, bus, addr, ep, kind, status, data, dlen):
        k = (bus, addr)
        st = self.msc_state.get(k)
        if not (ep & 0x80):
            if kind == "S" and data[:4] == sc.CBW_SIG:
                cbw = sc.parse_cbw(data)
                if not cbw or cbw["opcode"] is None:
                    return
                op = cbw["opcode"]
                self.scsi[k][op] += 1
                if op == 0x1B or op in WRITE_OPS or op >= 0xC0 or op not in SCSI:
                    self.scsi_events.append({"t": t, "bus": bus, "addr": addr, "lun": cbw["lun"], "opcode": f"0x{op:02x}",
                                             "name": SCSI.get(op, "VENDOR/UNKNOWN"), "cdb": cbw["cdb"].hex()})
                if op in (0x55, 0x15):
                    self.cve[k].setdefault("mode_select_t", t)
                    self.cve[k]["mode_select_len"] = cbw["xfer_len"]
                self.msc_state[k] = {**cbw, "t": t, "seen": 0, "first": None,
                                     "phase": "data" if cbw["dir_in"] and cbw["xfer_len"] else "csw"}
            return
        if kind != "C":
            return
        opdesc = f"opcode 0x{st['opcode']:02x}" if st else "no command"
        if status == -75:
            self.msc_note(t, bus, addr, "HIGH", f"bulk IN babble/EOVERFLOW: device sent more than the host buffer ({opdesc})")
            return
        if status != 0:
            return
        if st is None or st["phase"] == "done":
            if dlen:
                self.msc_note(t, bus, addr, "MEDIUM", f"unsolicited bulk IN data ({dlen} bytes) with no outstanding command")
            return
        is_csw = len(data) == 13 and data[:4] == sc.CSW_SIG
        if st["phase"] == "data" and not is_csw:
            st["seen"] += dlen
            if st["first"] is None:
                st["first"] = data
            if st["seen"] > st["xfer_len"]:
                self.msc_note(t, bus, addr, "HIGH", f"{st['seen']} bytes returned for {st['xfer_len']}-byte request ({opdesc})")
            if st["seen"] >= st["xfer_len"]:
                st["phase"] = "csw"
            return
        # CSW expected (or arrived early, skipping the data phase)
        if st["first"] is not None:
            parsed, f = sc.check_scsi_data(st["cdb"], st["first"], st["xfer_len"])
            for sev, m in f:
                self.msc_note(t, bus, addr, sev, m)
            for flag in ("is_ata", "cdl_advertised", "cve_2026_98232_trigger", "ata_feature_page"):
                if parsed.get(flag):
                    self.cve[k].setdefault(flag, t)
            if st["opcode"] == 0x12 and "vendor" in parsed:
                self.inquiry[k] = {"peripheral_type": PDT.get(parsed["peripheral_type"], f"0x{parsed['peripheral_type']:02x}"),
                                   "removable": parsed["removable"], "vendor": parsed["vendor"],
                                   "product": parsed["product"], "revision": parsed["revision"]}
        _, f = sc.check_csw(data, st["tag"], st["xfer_len"], st["seen"])
        for sev, m in f:
            self.msc_note(t, bus, addr, sev, f"{m} ({opdesc})")
        st["phase"] = "done"

    # ------------------------------------------------------------- HID
    @staticmethod
    def looks_like_keyboard(reports):
        good = 0
        for _, b in reports[:200]:
            if len(b) == 9 and b[0] in (1, 2, 3, 4, 5, 6):
                b = b[1:]
            if len(b) == 8 and b[1] == 0 and all(k <= 0xE7 for k in b[2:]):
                good += 1
        return good >= max(3, len(reports[:200]) // 2)

    @staticmethod
    def decode_keyboard(reports):
        text, keys, prev, combos = [], [], set(), []
        gui_prev, gui_used = False, False
        for t, b in reports:
            if len(b) == 9 and b[0] in (1, 2, 3, 4, 5, 6):
                b = b[1:]
            if len(b) < 8:
                continue
            mod = b[0]
            gui = bool(mod & 0x88)
            if gui and not gui_prev:
                gui_used = False
            cur = {k for k in b[2:8] if k > 3}
            new = cur - prev
            prev = cur
            mods = [MODS[i] for i in range(8) if mod & (1 << i)]
            shift = bool(mod & 0x22)
            for k in sorted(new):
                ch = KEYMAP.get(k, (f"[0x{k:02x}]",) * 2)[1 if shift else 0]
                keys.append((t, k, mods))
                nonshift = [m for m in mods if "SHIFT" not in m]
                if nonshift:
                    gui_used = True
                    label = "+".join(sorted(set(m[1:] for m in nonshift))) + "+" + ch.strip("[]").upper()
                    text.append(f"[{label}]")
                    combos.append((t, label))
                else:
                    text.append(ch)
            if gui_prev and not gui and not gui_used:
                text.append("[GUI]")          # Windows/Super key tapped alone (Start / launcher)
                combos.append((t, "GUI"))
            gui_prev = gui
        return "".join(text), keys, combos

    def analyze_hid(self):
        out = []
        for (bus, addr, ep), reps in self.hid_reports.items():
            if not self.looks_like_keyboard(reps):
                out.append({"bus": bus, "addr": addr, "endpoint": f"0x{ep:02x}", "reports": len(reps),
                            "kind": "non-keyboard HID/interrupt data"})
                continue
            text, keys, combos = self.decode_keyboard(reps)
            info = {"bus": bus, "addr": addr, "endpoint": f"0x{ep:02x}", "reports": len(reps), "kind": "KEYBOARD",
                    "keystrokes": len(keys), "text": text, "findings": []}
            if keys:
                ts = [k[0] for k in keys]
                dur = ts[-1] - ts[0]
                gaps = [b - a for a, b in zip(ts, ts[1:]) if b - a < 1.0]
                info["first_key_t"] = ts[0]
                info["duration_s"] = round(dur, 3)
                info["avg_keys_per_s"] = round(len(ts) / dur, 1) if dur > 0 else None
                window = max((sum(1 for x in ts if s <= x < s + 1) for s in ts), default=0)
                info["max_keys_in_1s"] = window
                if len(gaps) > 10:
                    info["gap_mean_ms"] = round(statistics.mean(gaps) * 1000, 2)
                    info["gap_stdev_ms"] = round(statistics.pstdev(gaps) * 1000, 2)
                if window >= 15:
                    info["findings"].append(f"inhuman typing speed: {window} keys within 1 s (automated injection)")
                if info.get("gap_stdev_ms") is not None and info["gap_stdev_ms"] < 8 and len(gaps) > 20:
                    info["findings"].append(f"machine-regular key timing (stdev {info['gap_stdev_ms']} ms)")
                cfg = self.devices[(bus, addr)]["set_config_t"]
                if cfg:
                    info["delay_after_configuration_s"] = round(ts[0] - cfg[0], 3)
                    info["findings"].append(f"first keystroke {info['delay_after_configuration_s']} s after "
                                            "SET_CONFIGURATION (payload delay)")
            for t, c in combos:
                if c.upper() in ("GUI+R", "GUI+X", "CTRL+ALT+T", "ALT+F2", "GUI+SPACE", "ALT+Y", "GUI",
                                 "CTRL+SHIFT+ENTER", "CTRL+SHIFT+ESC", "GUI+D", "GUI+L"):
                    info["findings"].append(f"t={t:.3f}s hotkey {c}")
            low = text.lower()
            for pat in SUSPICIOUS_TEXT:
                if re.search(pat, low):
                    info["findings"].append(f"typed text matches /{pat}/")
            info["urls_defanged"] = sorted({defang(u) for u in URL_RE.findall(text)})
            locks = Counter(LOCK_KEYS[k[1]] for k in keys if k[1] in LOCK_KEYS)
            if sum(locks.values()) >= 3:
                info["findings"].append(f"lock keys toggled {dict(locks)} - OS fingerprinting or LED signalling")
            out.append(info)
        for (bus, addr), leds in self.led_reports.items():
            changes = sum(1 for a, b in zip(leds, leds[1:]) if a[1] != b[1])
            out.append({"bus": bus, "addr": addr, "kind": "LED output reports", "count": len(leds),
                        "changes": changes,
                        "findings": [f"{changes} LED state changes - possible keystroke-reflection exfiltration / OS detection"]
                        if changes >= 10 else []})
        return out

    # ------------------------------------------------------------- summary
    def summarize(self):
        findings = []
        by_bus = defaultdict(list)
        for e in self.enumerations:
            by_bus[e["bus"]].append(e)
        ids_by_addr = {k: v["identities"] for k, v in self.devices.items()}
        enums = []
        for bus, evs in by_bus.items():
            for e in evs:
                ids = ids_by_addr.get((bus, e["new_addr"]), [])
                enums.append({**e, "identity": ids[0][1] if ids else "?"})
        if len(enums) > 1:
            idents = [e["identity"] for e in enums]
            gap = [round(b["t"] - a["t"], 3) for a, b in zip(enums, enums[1:])]
            sev = "HIGH" if len(set(idents)) > 1 else "MEDIUM"
            findings.append({"severity": sev, "finding": f"{len(enums)} enumerations in capture; identities in order "
                                                         f"{idents}; gaps {gap} s - re-enumeration / mode switch"})
        for k, d in self.devices.items():
            if len({i for _, i in d["identities"]}) > 1:
                findings.append({"severity": "HIGH", "finding": f"bus {k[0]} addr {k[1]} changed identity: {d['identities']}"})
            for st, n in d["errors"].items():
                if st in (-71, -32, -108, -19, -110, -75, -84):
                    name = {-71: "EPROTO", -32: "EPIPE/STALL", -108: "ESHUTDOWN (disconnect)", -19: "ENODEV",
                            -110: "ETIMEDOUT", -75: "EOVERFLOW", -84: "EILSEQ"}[st]
                    findings.append({"severity": "LOW" if st in (-108, -19, -32) else "MEDIUM",
                                     "finding": f"bus {k[0]} addr {k[1]}: {n} x {name}"})
        for ev in self.scsi_events:
            if ev["opcode"] == "0x1b":
                findings.append({"severity": "MEDIUM", "finding": f"t={ev['t']:.3f}s START STOP UNIT (cdb {ev['cdb']}) - eject; "
                                                                  "the classic usb_modeswitch trigger"})
            elif int(ev["opcode"], 16) in WRITE_OPS:
                findings.append({"severity": "HIGH", "finding": f"t={ev['t']:.3f}s host sent {ev['name']} to the evidence device "
                                                                "(write blocking failed?)"})
            else:
                findings.append({"severity": "HIGH", "finding": f"t={ev['t']:.3f}s vendor/unknown SCSI opcode {ev['opcode']} "
                                                                f"(cdb {ev['cdb']})"})
        for k, inq in self.inquiry.items():
            if inq["peripheral_type"] != "direct-access disk":
                findings.append({"severity": "MEDIUM", "finding": f"bus {k[0]} addr {k[1]} presents as {inq['peripheral_type']} "
                                                                  f"({inq['vendor']} {inq['product']}) - virtual CD/autorun-style"})
        for k, c in self.cve.items():
            stages = [n for n, key in (("identifies as ATA", "is_ata"), ("advertises CDL", "cdl_advertised"),
                                       ("host requested ATA Feature Control page", "ata_feature_page"),
                                       ("malformed MODE SENSE(10) trigger", "cve_2026_98232_trigger"),
                                       ("host sent MODE SELECT", "mode_select_t")) if key in c]
            if "cve_2026_98232_trigger" in c:
                leak = (" The MODE SELECT payload sent by the host may contain leaked KERNEL STACK bytes - this capture "
                        "now holds sensitive memory; handle accordingly." if "mode_select_t" in c else "")
                findings.append({"severity": "CRITICAL", "finding": f"bus {k[0]} addr {k[1]}: {sc.CVE_USB2SHELL} exploit "
                                 f"chain observed: {', '.join(stages)}.{leak} Check the host kernel version."})
            elif len(stages) >= 2 and ("cdl_advertised" in c or "ata_feature_page" in c):
                findings.append({"severity": "HIGH", "finding": f"bus {k[0]} addr {k[1]}: partial {sc.CVE_USB2SHELL} "
                                 f"preconditions: {', '.join(stages)}"})
        for m in self.msc_findings:
            findings.append({"severity": m["severity"], "finding": f"t={m['t']:.3f}s bus {m['bus']} addr {m['addr']} "
                                                                     f"mass-storage response: {m['finding']}"})
        for k, d in self.devices.items():
            for sstr in d["strings"]:
                for sev, m in sc.check_id_string("USB string descriptor", sstr):
                    findings.append({"severity": sev, "finding": f"bus {k[0]} addr {k[1]}: {m}"})
        for k, n in self.vendor_ctrl.items():
            findings.append({"severity": "LOW", "finding": f"vendor control requests to bus {k[0]} addr {k[1]}: {k[2]} x{n}"})
        hid = self.analyze_hid()
        for h in hid:
            for f in h.get("findings", []):
                findings.append({"severity": "HIGH" if h["kind"] == "KEYBOARD" else "MEDIUM",
                                 "finding": f"bus {h['bus']} addr {h['addr']} {h['kind']}: {f}"})
        return {"enumerations": enums, "hid": hid, "findings": findings}


def main():
    from branding import HelpParser
    ap = HelpParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("pcap")
    ap.add_argument("--bus", help="comma list of bus numbers to keep")
    ap.add_argument("--addr", help="comma list of device addresses to keep (address 0 always kept)")
    ap.add_argument("--out", default=None, help="output directory (default: <pcap>_analysis)")
    ap.add_argument("--write-filtered", help="also write a pcapng containing only the selected bus/addresses")
    a = ap.parse_args()
    buses = {int(x) for x in a.bus.split(",")} if a.bus else None
    addrs = {int(x) for x in a.addr.split(",")} if a.addr else None
    out = Path(a.out or (a.pcap + "_analysis"))
    out.mkdir(parents=True, exist_ok=True)

    if a.write_filtered and buses:
        flt = "usb.bus_id in {%s}" % ", ".join(map(str, buses))
        if addrs:
            flt += " && usb.device_address in {%s}" % ", ".join(map(str, sorted(addrs | {0})))
        subprocess.run(["tshark", "-r", a.pcap, "-Y", flt, "-w", a.write_filtered], check=False,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    an = Analyzer(buses, addrs)
    n = 0
    for row in run_tshark(a.pcap):
        an.feed(row)
        n += 1
    s = an.summarize()

    devs = {f"bus{b}-addr{d}": {"identities": v["identities"], "strings": sorted(v["strings"]),
                                "interface_classes": sorted(f"{c:02x}/{s_ if s_ is not None else 0:02x}/{p if p is not None else 0:02x}"
                                                            for c, s_, p in v["classes"]),
                                "set_configuration_t": v["set_config_t"], "errors": dict(v["errors"]),
                                "first_t": v["first_t"], "last_t": v["last_t"], "frames": v["frames"],
                                "scsi_commands": {SCSI.get(op, f"0x{op:02x}"): c for op, c in an.scsi.get((b, d), {}).items()},
                                "inquiry": an.inquiry.get((b, d))}
            for (b, d), v in sorted(an.devices.items())}
    result = {"pcap": a.pcap, "frames_parsed": n, "filter": {"bus": sorted(buses or []), "addr": sorted(addrs or [])},
              "devices": devs, **s, "timeline": sorted(an.timeline, key=lambda e: e["t"])}
    (out / "pcap_report.json").write_text(json.dumps(result, indent=2, default=str))
    with open(out / "usb_timeline.csv", "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=["t", "event", "bus", "addr", "detail"])
        w.writeheader()
        w.writerows(result["timeline"])
    kb = [h for h in s["hid"] if h["kind"] == "KEYBOARD"]
    if kb:
        with open(out / "decoded_keystrokes.txt", "w") as f:
            for h in kb:
                f.write(f"### bus {h['bus']} addr {h['addr']} ep {h['endpoint']} ({h['keystrokes']} keys)\n{h['text']}\n\n")

    L = [f"# USB capture analysis: {a.pcap}", "", f"Frames parsed (after filter): {n}", ""]
    L += ["## Findings", ""] + ([f"- **{f['severity']}** {f['finding']}" for f in
                                sorted(s["findings"], key=lambda f: {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}.get(f["severity"], 9))]
                               or ["- none"])
    L += ["", "## Enumerations (SET_ADDRESS)", ""] + [f"- t={e['t']:.3f}s bus {e['bus']} -> addr {e['new_addr']} identity {e['identity']}"
                                                     for e in s["enumerations"]]
    L += ["", "## Devices", ""]
    for k, v in devs.items():
        L.append(f"- **{k}** ids {[i for _, i in v['identities']]} strings {v['strings']} classes {v['interface_classes']} "
                 f"frames {v['frames']} SCSI {v['scsi_commands']} INQUIRY {v['inquiry']}")
    if kb:
        L += ["", "## Decoded keystrokes (US layout)", ""]
        for h in kb:
            L += [f"bus {h['bus']} addr {h['addr']}: {h['keystrokes']} keys, max {h.get('max_keys_in_1s')} keys/s, "
                  f"delay after config {h.get('delay_after_configuration_s')} s", "", "```", h["text"][:20000], "```"]
            if h.get("urls_defanged"):
                L += ["URLs typed: " + ", ".join(h["urls_defanged"])]
    if not an.hid_reports:
        L += ["", "_No HID interrupt data captured. Expected under quarantine (no driver polls the device). "
                  "To observe a keystroke payload, see docs/SOP.md 'Detonation in a sacrificial VM'._"]
    (out / "pcap_report.md").write_text("\n".join(L) + "\n")
    print("\n".join(L[:60]))
    print(f"\n[+] full report: {out / 'pcap_report.md'}")


if __name__ == "__main__":
    main()
