#!/usr/bin/env python3
"""
usb_triage.py - Quarantined live triage of an unknown USB device.

Workflow (each phase is logged with UTC timestamps into the case folder):

  0. Pre-flight: verify host is in USB quarantine (bin/usb_lockdown.sh enable),
     start a usbmon packet capture (dumpcap).
  1. Phase A - UNAUTHORIZED enumeration: you plug the device in. The kernel
     reads its descriptors but does not configure it or bind ANY driver. We
     parse descriptors, score risk, and watch for re-enumeration / new devices
     (mode switching, hidden hubs, piggybacked MCUs) for --pre-watch seconds.
  2. Phase B - CONFIGURED, interfaces still unauthorized (optional, --configure
     or implied by --image): the host sends SET_CONFIGURATION, which is the
     trigger many implants wait for. No interface driver binds, so injected
     keystrokes, fake NICs, serial ports etc. go nowhere. Watch --watch seconds.
  3. Phase C - IMAGE (optional, --image): ONLY Mass-Storage (class 0x08)
     interfaces are authorized. Block device forced read-only, imaged with
     SHA-256/MD5, then re-read and re-hashed to detect devices that serve
     different content on different reads.
  4. Device is de-authorized; you unplug it. Capture stops and is analyzed.

Nothing here proves a device is safe: firmware can wait for hours, for a
specific host OS, or for a remote trigger (WiFi). Image once, then never
plug the original into a production system.

Run as root:  sudo python3 bin/usb_triage.py --case CASE-001 --claimed storage --image
"""
import argparse
import datetime as dt
import hashlib
import json
import os
import platform
import re
import shutil
import signal
import subprocess
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parent
SYS_USB = Path("/sys/bus/usb/devices")
sys.path.insert(0, str(HERE))
import scsi_checks as sc  # noqa: E402

CLASS_NAMES = {
    0x00: "Per-interface", 0x01: "Audio", 0x02: "CDC-Control (serial/network)",
    0x03: "HID", 0x05: "Physical", 0x06: "Image (PTP/MTP)", 0x07: "Printer",
    0x08: "Mass Storage", 0x09: "Hub", 0x0A: "CDC-Data", 0x0B: "Smart Card",
    0x0D: "Content Security", 0x0E: "Video", 0x0F: "Personal Healthcare",
    0x10: "Audio/Video", 0x11: "Billboard", 0x12: "USB-C Bridge",
    0xDC: "Diagnostic", 0xE0: "Wireless Controller (Bluetooth/RNDIS)",
    0xEF: "Miscellaneous", 0xFE: "Application Specific (DFU/IrDA/TMC)",
    0xFF: "Vendor Specific",
}
CDC_SUBCLASS = {0x02: "ACM (serial)", 0x06: "ECM (ethernet)", 0x0A: "MBIM? / ATM",
                0x0B: "EEM?", 0x0D: "NCM (ethernet)", 0x0E: "MBIM (mobile broadband)"}
HID_PROTO = {0: "none", 1: "BOOT KEYBOARD", 2: "boot mouse"}

# ----------------------------------------------------------------- utilities

def utcnow():
    return dt.datetime.now(dt.timezone.utc).isoformat(timespec="milliseconds")


class Log:
    def __init__(self, path):
        self.f = open(path, "a", buffering=1)

    def __call__(self, msg, level="INFO"):
        line = f"{utcnow()} [{level}] {msg}"
        print(line, flush=True)
        self.f.write(line + "\n")


def rd(path, binary=False):
    try:
        return Path(path).read_bytes() if binary else Path(path).read_text(errors="replace").strip()
    except OSError:
        return None


def wr(path, value):
    Path(path).write_text(str(value))


def sha256_file(path, bufsize=4 << 20):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(bufsize), b""):
            h.update(chunk)
    return h.hexdigest()


# ------------------------------------------------------ descriptor parsing

def parse_descriptors(raw):
    """Parse the raw blob from /sys/bus/usb/devices/<dev>/descriptors
    (device descriptor followed by every full configuration descriptor)."""
    out = {"device": None, "configs": [], "anomalies": []}
    if not raw or len(raw) < 18:
        out["anomalies"].append("descriptor blob missing/short")
        return out
    i, cfg, intf = 0, None, None
    while i + 2 <= len(raw):
        blen, btype = raw[i], raw[i + 1]
        if blen < 2 or i + blen > len(raw):
            out["anomalies"].append(f"malformed descriptor at offset {i} (bLength={blen})")
            break
        d = raw[i:i + blen]
        if btype == 0x01 and blen >= 18:
            out["device"] = {
                "bcdUSB": f"{d[3]:x}.{d[2]:02x}", "bDeviceClass": d[4],
                "bDeviceSubClass": d[5], "bDeviceProtocol": d[6],
                "bMaxPacketSize0": d[7],
                "idVendor": f"{int.from_bytes(d[8:10], 'little'):04x}",
                "idProduct": f"{int.from_bytes(d[10:12], 'little'):04x}",
                "bcdDevice": f"{d[13]:x}.{d[12]:02x}",
                "bNumConfigurations": d[17],
            }
        elif btype == 0x02 and blen >= 9:
            cfg = {"bConfigurationValue": d[5], "bNumInterfaces": d[4],
                   "wTotalLength": int.from_bytes(d[2:4], "little"),
                   "self_powered": bool(d[7] & 0x40), "remote_wakeup": bool(d[7] & 0x20),
                   "maxpower_mA": d[8] * 2, "interfaces": [], "iads": []}
            out["configs"].append(cfg)
            intf = None
        elif btype == 0x04 and blen >= 9 and cfg is not None:
            intf = {"bInterfaceNumber": d[2], "bAlternateSetting": d[3],
                    "bNumEndpoints": d[4], "class": d[5], "subclass": d[6],
                    "protocol": d[7], "endpoints": [], "hid": None, "extra": []}
            cfg["interfaces"].append(intf)
        elif btype == 0x05 and blen >= 7 and intf is not None:
            intf["endpoints"].append({
                "address": f"0x{d[2]:02x}", "dir": "IN" if d[2] & 0x80 else "OUT",
                "type": ["control", "isochronous", "bulk", "interrupt"][d[3] & 3],
                "wMaxPacketSize": int.from_bytes(d[4:6], "little") & 0x7FF,
                "bInterval": d[6]})
        elif btype == 0x21 and intf is not None and intf["class"] == 0x03 and blen >= 9:
            intf["hid"] = {"bcdHID": f"{d[3]:x}.{d[2]:02x}", "country": d[4],
                           "report_desc_len": int.from_bytes(d[7:9], "little")}
        elif btype == 0x0B and cfg is not None and blen >= 8:
            cfg["iads"].append({"first": d[2], "count": d[3], "class": d[4], "subclass": d[5], "protocol": d[6]})
        elif intf is not None:
            intf["extra"].append(f"type=0x{btype:02x} len={blen}")
        i += blen
    if i != len(raw):
        out["anomalies"].append(f"{len(raw) - i} trailing bytes after descriptors")
    return out


def describe_interface(it):
    c = it["class"]
    name = CLASS_NAMES.get(c, f"class 0x{c:02x}")
    if c == 0x03:
        name += f" (subclass {it['subclass']}, protocol {HID_PROTO.get(it['protocol'], it['protocol'])})"
    elif c == 0x02:
        name += f" [{CDC_SUBCLASS.get(it['subclass'], hex(it['subclass']))}]"
    elif c == 0xE0 and it["subclass"] == 1 and it["protocol"] == 3:
        name += " [RNDIS network]"
    elif c == 0xEF and it["subclass"] == 4 and it["protocol"] == 1:
        name += " [RNDIS network]"
    elif c == 0xFE and it["subclass"] == 1:
        name += " [DFU firmware update]"
    elif c == 0x08:
        name += f" (subclass 0x{it['subclass']:02x}, protocol 0x{it['protocol']:02x})"
    return name


# ------------------------------------------------------------ sysfs model

def usb_device_names():
    """USB device (not interface, not root hub) directory names, e.g. '1-4.2'."""
    try:
        return {p.name for p in SYS_USB.iterdir() if ":" not in p.name and not p.name.startswith("usb")}
    except OSError:
        return set()


def _driver(path):
    try:
        return os.path.basename(os.readlink(path / "driver"))
    except OSError:
        return None


def snapshot(name):
    p = SYS_USB / name
    attrs = {}
    for a in ("idVendor", "idProduct", "bcdDevice", "manufacturer", "product", "serial",
              "speed", "version", "bDeviceClass", "bNumConfigurations", "bNumInterfaces",
              "bConfigurationValue", "bMaxPower", "bmAttributes", "busnum", "devnum",
              "devpath", "authorized", "removable", "maxchild", "quirks"):
        attrs[a] = rd(p / a)
    raw = rd(p / "descriptors", binary=True) or b""
    interfaces = []
    for ip in sorted(p.glob(f"{name}:*")):
        interfaces.append({
            "name": ip.name,
            "authorized": rd(ip / "authorized"),
            "class": rd(ip / "bInterfaceClass"), "subclass": rd(ip / "bInterfaceSubClass"),
            "protocol": rd(ip / "bInterfaceProtocol"),
            "driver": _driver(ip),
            "interface_string": rd(ip / "interface"),
        })
    return {"name": name, "seen_utc": utcnow(), "sysfs": str(p.resolve()), "attrs": attrs,
            "descriptors_hex": raw.hex(), "parsed": parse_descriptors(raw),
            "live_interfaces": interfaces}


def find_block_devices(dev_sysfs):
    found = []
    for b in Path("/sys/block").iterdir():
        try:
            real = str((b / "device").resolve())
        except OSError:
            continue
        if real.startswith(dev_sysfs + "/"):
            found.append(b.name)
    return sorted(found)


# --------------------------------------------------------------- risk scoring

def load_intel():
    try:
        return json.loads((REPO / "data" / "suspicious_usb_ids.json").read_text())
    except (OSError, ValueError):
        return {"ids": [], "string_keywords": []}


def assess(snap, claimed, intel, events_for_port, protocol_findings=None):
    findings = []

    def add(score, sev, msg):
        findings.append({"score": score, "severity": sev, "finding": msg})

    a, parsed = snap["attrs"], snap["parsed"]
    vid, pid = (a.get("idVendor") or "").lower(), (a.get("idProduct") or "").lower()
    strings = " ".join(filter(None, [a.get("manufacturer"), a.get("product"), a.get("serial")])).lower()

    for e in intel.get("ids", []):
        if e["vid"] == vid and e["pid"] in ("*", pid):
            add(40, "HIGH", f"VID:PID {vid}:{pid} matches programmable/attack hardware list: {e['note']}")
    for kw in intel.get("string_keywords", []):
        if kw in strings:
            add(30, "HIGH", f"descriptor strings contain suspicious keyword '{kw}'")
    for field in ("manufacturer", "product", "serial"):
        for sev, msg in sc.check_id_string(f"USB {field} string", a.get(field)):
            add({"HIGH": 40, "MEDIUM": 15}.get(sev, 5), sev, msg)
    for it in snap.get("live_interfaces", []):
        for sev, msg in sc.check_id_string(f"interface {it['name']} string", it.get("interface_string")):
            add({"HIGH": 40, "MEDIUM": 15}.get(sev, 5), sev, msg)
    if vid == "1d6b" and pid not in ("0001", "0002", "0003"):
        add(40, "HIGH", "Linux Foundation VID on a non-root-hub device: Linux USB gadget (Pi Zero/P4wnP1-style)")
    if "linux" in strings and "gadget" in strings:
        add(30, "HIGH", "strings indicate a Linux USB gadget")

    ifaces = [it for cfg in parsed["configs"] for it in cfg["interfaces"]]
    classes = {it["class"] for it in ifaces}
    dev = parsed["device"] or {}
    if dev.get("bDeviceClass") == 0x09:
        classes.add(0x09)

    has_hid = 0x03 in classes
    has_kbd = any(it["class"] == 3 and it["protocol"] == 1 for it in ifaces)
    has_msc = 0x08 in classes
    has_net = any((it["class"] == 2 and it["subclass"] in (6, 0x0D, 0x0E, 0x0A)) or
                  (it["class"] == 0xE0 and it["subclass"] == 1 and it["protocol"] == 3) or
                  (it["class"] == 0xEF and it["subclass"] == 4) for it in ifaces)
    has_acm = any(it["class"] == 2 and it["subclass"] == 2 for it in ifaces)

    if has_kbd and claimed != "keyboard":
        add(50, "HIGH", "exposes a BOOT KEYBOARD interface - keystroke injection capable")
    elif has_hid and claimed not in ("keyboard", "mouse", "hid"):
        add(35, "HIGH", "exposes a HID interface (could be a keyboard - check report descriptor) on a device claimed to be "
                        f"'{claimed}'")
    if has_hid and has_msc:
        add(30, "HIGH", "HID + Mass Storage composite: classic BadUSB / Bash-Bunny-style layout")
    if has_net and claimed != "network":
        add(40, "HIGH", "exposes a USB network adapter (ECM/NCM/RNDIS) - traffic hijack / PoisonTap / LAN-Turtle pattern")
    if has_acm and claimed not in ("serial", "devboard"):
        add(15, "MEDIUM", "exposes a CDC-ACM serial port (microcontroller / gadget console)")
    if 0x09 in classes and claimed not in ("hub", "dock"):
        add(35, "HIGH", "device is a HUB - possible hidden internal hub with a piggy-backed implant")
    if any(it["class"] == 0xFE and it["subclass"] == 1 for it in ifaces):
        add(15, "MEDIUM", "DFU interface: firmware can be re-flashed over USB")
    if 0xFF in classes:
        add(10, "MEDIUM", "vendor-specific interface(s) present")
    if claimed == "cable" and ifaces:
        add(60, "CRITICAL", "a 'cable' enumerated as a USB device at all - charge/data cables have NO electronics that enumerate (O.MG-style implant)")
    if len(parsed["configs"]) > 1 or (dev.get("bNumConfigurations") or 0) > 1:
        add(10, "MEDIUM", f"{len(parsed['configs'])} configurations - device has alternate personalities")
    if has_msc and not a.get("serial"):
        add(5, "LOW", "mass storage device without serial number (common on cheap clones, also on DIY devices)")
    if any(it["class"] == 8 and it["subclass"] == 0x02 for it in ifaces):
        add(10, "MEDIUM", "MSC subclass 0x02 (MMC-5/CD-ROM): may present a virtual CD-ROM (autorun / installer)")
    for cfg in parsed["configs"]:
        if cfg["maxpower_mA"] >= 400 and claimed in ("storage", "cable"):
            add(5, "LOW", f"requests {cfg['maxpower_mA']} mA - high for a simple flash drive (radio/MCU?)")
    for an in parsed["anomalies"]:
        add(15, "MEDIUM", f"descriptor anomaly: {an}")

    # behaviour over time on the same physical port
    adds = [e for e in events_for_port if e["event"] == "add"]
    if len(adds) > 1:
        ids = {f"{e.get('vid')}:{e.get('pid')}" for e in adds}
        if len(ids) > 1:
            add(50, "HIGH", f"identity changed on the same port during observation: {sorted(ids)} (MODE SWITCH)")
        else:
            add(40, "HIGH", f"re-enumerated {len(adds)} times on the same port during observation")
    for e in events_for_port:
        if e["event"] == "descriptor_change":
            add(45, "HIGH", f"descriptors changed while attached at {e['t']}")
        if e["event"] == "add" and e.get("child_of_suspect"):
            add(45, "HIGH", f"new downstream device {e['name']} ({e.get('vid')}:{e.get('pid')}) appeared behind the suspect at {e['t']}")

    seen = set()
    for pf in protocol_findings or []:
        key = re.sub(r"\d+", "#", pf["finding"])[:100]
        if key in seen:
            continue
        seen.add(key)
        add({"CRITICAL": 70, "HIGH": 40, "MEDIUM": 15}.get(pf["severity"], 5), pf["severity"],
            "storage protocol: " + pf["finding"])
    score = min(100, sum(f["score"] for f in findings))
    verdict = ("CRITICAL" if score >= 70 else "HIGH" if score >= 40 else
               "MEDIUM" if score >= 15 else "LOW")
    return {"score": score, "verdict": verdict, "findings": findings,
            "capabilities": {"hid": has_hid, "keyboard": has_kbd, "mass_storage": has_msc,
                             "network": has_net, "serial": has_acm, "hub": 0x09 in classes}}


# ----------------------------------------------------------------- triage

class Triage:
    def __init__(self, args):
        self.args = args
        self.case = Path(args.out).resolve() / args.case
        (self.case / "evidence").mkdir(parents=True, exist_ok=True)
        self.log = Log(self.case / "triage.log")
        self.intel = load_intel()
        self.baseline = set()
        self.tracked = {}       # name -> latest snapshot
        self.events = []
        self.root_port = None   # e.g. "1-4" : the port the suspect was plugged into
        self.cap_proc = None
        self.udev_proc = None
        self.t0 = time.monotonic()
        self.pcap = self.case / "evidence" / "usb_capture.pcapng"
        self.report = {"case": args.case, "examiner": args.examiner, "claimed": args.claimed,
                       "notes": args.notes, "host": platform.node(), "kernel": platform.release(),
                       "tool": "usb-forensics/usb_triage.py", "started_utc": utcnow(),
                       "phases": [], "devices": {}, "events": self.events, "imaging": []}

    # ---- pre-flight
    def preflight(self):
        if os.geteuid() != 0:
            sys.exit("Must run as root (sudo).")
        buses = sorted(SYS_USB.glob("usb*"))
        bad = [b.name for b in buses if rd(b / "authorized_default") not in ("0",)]
        if bad:
            self.log(f"USB quarantine not active on {bad}; enabling via usb_lockdown.sh", "WARN")
            subprocess.run([str(HERE / "usb_lockdown.sh"), "enable"], check=True)
        bad = [b.name for b in buses if rd(b / "authorized_default") != "0"]
        if bad:
            sys.exit(f"Could not enable quarantine on {bad}; aborting.")
        if subprocess.run(["systemctl", "is-active", "--quiet", "udisks2"]).returncode == 0:
            self.log("udisks2 is active - automount risk!", "WARN")
        for e in self.kernel_exposure():
            lvl = "WARN" if e["status"] == "vulnerable" else "INFO"
            self.log(f"host kernel {platform.release()} vs {e['cve']}: {e['status'].upper()} ({e['detail']})", lvl)
        self.baseline = usb_device_names()
        self.log(f"baseline: {len(self.baseline)} USB devices already attached (ignored)")

    def start_capture(self):
        if self.args.no_capture:
            return
        if not shutil.which("dumpcap"):
            self.log("dumpcap not found - no USB packet capture", "WARN")
            return
        subprocess.run(["modprobe", "usbmon"], check=False)
        iface = f"usbmon{self.args.bus or 0}"
        if not self.args.bus:
            self.log("capturing ALL buses (usbmon0). The capture will include traffic from your own "
                     "keyboard (e.g. typed passwords). Prefer --bus N with the suspect on a dedicated "
                     "bus; a filtered copy is produced at the end.", "WARN")
        self.cap_proc = subprocess.Popen(["dumpcap", "-q", "-i", iface, "-w", str(self.pcap)],
                                         stdout=subprocess.DEVNULL, stderr=open(self.case / "dumpcap.log", "w"))
        time.sleep(1.5)
        if self.cap_proc.poll() is not None:
            self.log(f"dumpcap failed to start, see dumpcap.log", "ERROR")
            self.cap_proc = None
        else:
            self.log(f"USB capture started on {iface} -> {self.pcap}")
        if shutil.which("udevadm"):
            self.udev_proc = subprocess.Popen(["udevadm", "monitor", "--kernel", "--udev", "--property",
                                               "--subsystem-match=usb", "--subsystem-match=block",
                                               "--subsystem-match=net", "--subsystem-match=tty",
                                               "--subsystem-match=hid", "--subsystem-match=input"],
                                              stdout=open(self.case / "udev_monitor.log", "w"),
                                              stderr=subprocess.STDOUT)

    def stop_capture(self):
        for p in (self.cap_proc, self.udev_proc):
            if p and p.poll() is None:
                p.send_signal(signal.SIGINT)
                try:
                    p.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    p.kill()

    # ---- observation
    def is_suspect(self, name):
        if self.root_port is None:
            return name not in self.baseline
        return name == self.root_port or name.startswith(self.root_port + ".")

    def record(self, event, name, snap=None, **kw):
        e = {"t": utcnow(), "mono": round(time.monotonic() - self.t0, 3), "event": event, "name": name, **kw}
        if snap:
            e.update(vid=snap["attrs"]["idVendor"], pid=snap["attrs"]["idProduct"],
                     product=snap["attrs"]["product"], manufacturer=snap["attrs"]["manufacturer"],
                     busnum=snap["attrs"]["busnum"], devnum=snap["attrs"]["devnum"])
        self.events.append(e)
        desc = f"{e.get('vid')}:{e.get('pid')} '{e.get('manufacturer')}' '{e.get('product')}'" if snap else ""
        self.log(f"EVENT {event:<17} {name:<10} {desc} {kw if kw else ''}",
                 "WARN" if event in ("remove", "descriptor_change") or kw.get("child_of_suspect") else "INFO")

    def poll_once(self):
        cur = usb_device_names()
        for name in sorted(cur - set(self.tracked) - self.baseline):
            if not self.is_suspect(name):
                continue
            time.sleep(0.05)  # let sysfs settle
            snap = snapshot(name)
            if self.root_port is None:
                self.root_port = name
                self.log(f"suspect device detected on port {name} (bus {snap['attrs']['busnum']})")
                if self.args.bus and str(self.args.bus) != str(snap["attrs"]["busnum"]):
                    self.log(f"suspect is on bus {snap['attrs']['busnum']} but capture is on usbmon{self.args.bus} - "
                             "traffic will NOT be captured. Abort (Ctrl-C) and use the right port/--bus.", "ERROR")
            child = name != self.root_port
            self.tracked[name] = snap
            self.report["devices"].setdefault(name, []).append(snap)
            if child:
                self.record("add", name, snap, child_of_suspect=True)
            else:
                self.record("add", name, snap)
            first_cfg = snap["parsed"]["configs"][0]["interfaces"] if snap["parsed"]["configs"] else []
            for it in first_cfg:
                self.log(f"      interface {it['bInterfaceNumber']}.{it['bAlternateSetting']}: {describe_interface(it)}")
        for name in sorted(set(self.tracked) - cur):
            self.record("remove", name)
            del self.tracked[name]
        for name, old in list(self.tracked.items()):
            raw = rd(SYS_USB / name / "descriptors", binary=True)
            if raw is not None and raw.hex() != old["descriptors_hex"]:
                snap = snapshot(name)
                self.tracked[name] = snap
                self.report["devices"][name].append(snap)
                self.record("descriptor_change", name, snap)
            # new interfaces appearing / drivers binding
            ifs = sorted(p.name for p in (SYS_USB / name).glob(f"{name}:*")) if (SYS_USB / name).exists() else []
            if ifs != [i["name"] for i in old["live_interfaces"]]:
                snap = snapshot(name)
                self.tracked[name] = snap
                self.record("interfaces_changed", name, snap,
                            interfaces=[f"{i['name']} cls={i['class']} auth={i['authorized']} drv={i['driver']}"
                                        for i in snap["live_interfaces"]])
            for i in old["live_interfaces"]:
                drv = _driver(SYS_USB / i["name"])
                if drv and drv != i["driver"] and drv != "usb-storage" and drv != "uas":
                    self.record("driver_bound", i["name"], driver=drv)
                    i["driver"] = drv

    def safe_poll(self):
        try:
            self.poll_once()
        except OSError as e:     # device vanished mid-read; next poll records the removal
            self.log(f"sysfs read race: {e}", "DEBUG")

    def observe(self, seconds, label):
        self.log(f"--- observing for {seconds}s ({label}); Ctrl-C to end early ---")
        end = time.monotonic() + seconds
        try:
            while time.monotonic() < end:
                self.safe_poll()
                time.sleep(0.1)
        except KeyboardInterrupt:
            self.log("observation ended early by examiner")

    def wait_for_plug(self):
        self.t0 = time.monotonic()
        print("\n" + "=" * 70)
        print(" PLUG THE SUSPECT DEVICE IN NOW (into the isolated port/hub).")
        print(f" Waiting up to {self.args.plug_timeout}s ...")
        print("=" * 70 + "\n")
        end = time.monotonic() + self.args.plug_timeout
        while time.monotonic() < end and self.root_port is None:
            self.safe_poll()
            time.sleep(0.05)
        if self.root_port is None:
            self.log("no new USB device detected (a pure power-only cable, a dead device, or an implant "
                     "that waits before enumerating - consider a longer --plug-timeout)", "WARN")
            return False
        return True

    def assess_all(self, phase):
        out = {}
        for name, snaps in self.report["devices"].items():
            port_events = [e for e in self.events if e["name"] == name or e.get("child_of_suspect")]
            pf = [f for f in self.report.get("storage_protocol_findings", []) if f.get("usb_port") == name]
            out[name] = assess(snaps[-1], self.args.claimed, self.intel, port_events, pf)
            r = out[name]
            self.log(f"RISK [{phase}] {name}: {r['verdict']} (score {r['score']})",
                     "WARN" if r["score"] >= 40 else "INFO")
            for f in r["findings"]:
                self.log(f"   - [{f['severity']}] {f['finding']}")
        self.report["phases"].append({"phase": phase, "t": utcnow(), "assessment": out})
        return out

    # ---- authorization control
    def authorize_device(self, name):
        p = SYS_USB / name
        if rd(p / "authorized") == "1":
            return
        self.log(f"authorizing device {name} (configuration only; interfaces stay unauthorized)")
        wr(p / "authorized", 1)

    @staticmethod
    def probe(iface_name):
        """Authorizing an interface does not bind a driver; ask the bus to probe it."""
        try:
            Path("/sys/bus/usb/drivers_probe").write_text(iface_name)
        except OSError:
            pass

    def authorize_hub_interfaces(self, name):
        """Let the kernel hub driver run on a suspect hub so any hidden downstream
        device enumerates. Bus policy keeps those children UNAUTHORIZED."""
        for ip in sorted((SYS_USB / name).glob(f"{name}:*")):
            if rd(ip / "bInterfaceClass") == "09" and rd(ip / "authorized") != "1":
                self.log(f"authorizing HUB interface {ip.name} to reveal hidden downstream devices", "WARN")
                wr(ip / "authorized", 1)
                self.probe(ip.name)

    def storage_interfaces(self, name):
        """[(sysfs_iface_name, interface_number, alt, protocol, ep_in, ep_out)] for mass-storage interfaces."""
        snap = snapshot(name)
        out = []
        cfgval = rd(SYS_USB / name / "bConfigurationValue")
        cfgs = [c for c in snap["parsed"]["configs"] if str(c["bConfigurationValue"]) == cfgval] or snap["parsed"]["configs"][:1]
        for cfg in cfgs:
            for it in cfg["interfaces"]:
                if it["class"] != 8:
                    continue
                ein = next((int(e["address"], 16) for e in it["endpoints"] if e["type"] == "bulk" and e["dir"] == "IN"), None)
                eout = next((int(e["address"], 16) for e in it["endpoints"] if e["type"] == "bulk" and e["dir"] == "OUT"), None)
                out.append((f"{name}:{cfg['bConfigurationValue']}.{it['bInterfaceNumber']}", it["bInterfaceNumber"],
                            it["bAlternateSetting"], it["protocol"], ein, eout))
        return out

    # ---- kernel-driver guards (user-space / VM imaging)
    def guard_storage_drivers(self, vid, pid):
        """Stop usb-storage/uas from ever binding this device: IGNORE_DEVICE quirk + bus autoprobe off."""
        self._guards = []
        for mod in ("usb_storage", "uas"):
            subprocess.run(["modprobe", mod], capture_output=True)
            q = Path(f"/sys/module/{mod}/parameters/quirks")
            if q.exists():
                old = q.read_text().strip()
                entry = f"{vid}:{pid}:i"
                q.write_text(",".join(x for x in (old, entry) if x))
                self._guards.append((q, old))
                self.log(f"{mod}: quirk {entry} (IGNORE_DEVICE) set")
            else:
                self.log(f"{mod}: no quirks parameter - relying on autoprobe guard", "WARN")
        ap = Path("/sys/bus/usb/drivers_autoprobe")
        if ap.exists():
            self._guards.append((ap, ap.read_text().strip()))
            ap.write_text("0")
            self.log("USB bus drivers_autoprobe=0 for the duration of imaging")

    def release_guards(self):
        for path, old in reversed(getattr(self, "_guards", [])):
            try:
                path.write_text(old)
            except OSError as e:
                self.log(f"could not restore {path}: {e}", "ERROR")
        self._guards = []

    def ensure_unbound(self, iface):
        drv = _driver(SYS_USB / iface)
        if drv:
            self.log(f"interface {iface} got bound to '{drv}' - the host SCSI stack WAS exposed; unbinding", "ERROR")
            try:
                Path(f"/sys/bus/usb/drivers/{drv}/unbind").write_text(iface)
            except OSError as e:
                self.log(f"unbind failed: {e}", "ERROR")
            return False
        return True

    def kernel_exposure(self):
        res = sc.kernel_exposure(platform.release())
        self.report["host_kernel_exposure"] = res
        return res

    def deauthorize(self):
        for name in sorted(self.tracked, key=len, reverse=True):
            p = SYS_USB / name / "authorized"
            if p.exists():
                try:
                    wr(p, 0)
                    self.log(f"de-authorized {name}")
                except OSError as e:
                    self.log(f"could not de-authorize {name}: {e}", "WARN")

    # ---- imaging
    def image_block(self, blk, name):
        dev = f"/dev/{blk}"
        subprocess.run(["blockdev", "--setro", dev], check=False)
        ro = rd(f"/sys/block/{blk}/ro")
        size = int(rd(f"/sys/block/{blk}/size") or 0) * 512
        info = {"block": blk, "size_bytes": size, "ro": ro,
                "vendor": rd(f"/sys/block/{blk}/device/vendor"), "model": rd(f"/sys/block/{blk}/device/model"),
                "rev": rd(f"/sys/block/{blk}/device/rev"), "usb_port": name}
        if ro != "1":
            self.log(f"{dev} is NOT read-only; refusing to image (use a hardware write blocker)", "ERROR")
            info["error"] = "not read-only"
            return info
        if size == 0:
            self.log(f"{dev} reports 0 bytes (no media?)", "WARN")
            info["error"] = "zero size"
            return info
        free = shutil.disk_usage(self.case).free
        if free < size * 1.05:
            self.log(f"not enough space in {self.case} ({free} < {size})", "ERROR")
            info["error"] = "insufficient space"
            return info

        img = self.case / "evidence" / f"{self.args.case}_{blk}.dd"
        self.log(f"imaging {dev} ({size / 1e9:.2f} GB, {info['vendor']} {info['model']}) -> {img}")
        sha, md5 = hashlib.sha256(), hashlib.md5()
        bad = []
        chunk, sector = 1 << 20, 512
        t0, done = time.time(), 0
        with open(dev, "rb", buffering=0) as src, open(img, "wb") as dst:
            while done < size:
                want = min(chunk, size - done)
                try:
                    src.seek(done)
                    buf = src.read(want)
                    if len(buf) != want:
                        raise OSError(f"short read {len(buf)}/{want}")
                except OSError:
                    buf = bytearray()
                    for off in range(done, done + want, sector):
                        try:
                            src.seek(off)
                            b = src.read(sector)
                            if len(b) != sector:
                                raise OSError("short")
                        except OSError:
                            b = b"\x00" * sector
                            bad.append(off // sector)
                        buf += b
                    buf = bytes(buf)
                dst.write(buf)
                sha.update(buf)
                md5.update(buf)
                done += want
                if done % (64 << 20) < chunk or done == size:
                    rate = done / max(time.time() - t0, 0.001) / 1e6
                    print(f"\r   {done / size * 100:5.1f}%  {done / 1e6:,.0f} MB  {rate:.1f} MB/s", end="", flush=True)
        print()
        info.update(image=str(img), sha256=sha.hexdigest(), md5=md5.hexdigest(),
                    bad_sectors=len(bad), bad_sector_list=bad[:1000],
                    seconds=round(time.time() - t0, 1))
        if bad:
            self.log(f"{len(bad)} unreadable sectors zero-filled", "WARN")
        (img.parent / (img.name + ".sha256")).write_text(f"{info['sha256']}  {img.name}\n")
        (img.parent / (img.name + ".md5")).write_text(f"{info['md5']}  {img.name}\n")
        self.log(f"acquisition hash sha256={info['sha256']} md5={info['md5']}")

        # verify image file on disk
        info["image_file_sha256_ok"] = sha256_file(img) == info["sha256"]
        self.log(f"image file re-hash: {'MATCH' if info['image_file_sha256_ok'] else 'MISMATCH'}",
                 "INFO" if info["image_file_sha256_ok"] else "ERROR")

        # second read of the DEVICE: detects content that changes between reads
        if self.args.verify_pass:
            subprocess.run(["blockdev", "--flushbufs", dev], check=False)
            try:
                with open("/proc/sys/vm/drop_caches", "w") as f:
                    f.write("1")
            except OSError:
                pass
            h2 = hashlib.sha256()
            try:
                with open(dev, "rb", buffering=0) as src:
                    for b in iter(lambda: src.read(chunk), b""):
                        h2.update(b)
                info["second_read_sha256"] = h2.hexdigest()
                same = info["second_read_sha256"] == info["sha256"]
                info["second_read_match"] = same
                if same:
                    self.log("second device read: hash MATCH")
                elif bad:
                    self.log("second device read differs; unreadable sectors make that expected", "WARN")
                else:
                    self.log("second device read hash DIFFERS from first read - device content is not "
                             "stable (failing flash, or firmware serving different data per read)", "ERROR")
            except OSError as e:
                info["second_read_error"] = str(e)
                self.log(f"second read failed: {e}", "WARN")
        return info

    def do_imaging(self):
        if not self.root_port or self.root_port not in self.tracked:
            self.log("suspect no longer attached; cannot image", "ERROR")
            return
        targets = [n for n in self.tracked
                   if any(it["class"] == 8 for cfg in self.tracked[n]["parsed"]["configs"] for it in cfg["interfaces"])]
        if not targets:
            self.log("no mass-storage interface on the suspect; nothing to image")
            return
        mode = self.args.imaging_mode
        exposure = self.kernel_exposure()
        vuln = [e for e in exposure if e["status"] == "vulnerable"]
        if mode == "kernel":
            self.log("KERNEL imaging mode: the host's usb-storage/uas/SCSI/sd/partition code WILL parse data from the "
                     "suspect device. This is the attack surface of storage-protocol exploits.", "WARN")
            if vuln and not self.args.force_kernel_imaging:
                for e in vuln:
                    self.log(f"host kernel {platform.release()} is VULNERABLE to {e['cve']} ({e['name']}): {e['detail']}", "ERROR")
                self.log("refusing kernel-mode imaging (use the default --imaging-mode userspace, patch the kernel, "
                         "or --force-kernel-imaging on a sacrificial host)", "ERROR")
                return
        for name in targets:
            r = assess(self.tracked[name], self.args.claimed, self.intel, [e for e in self.events if e["name"] == name])
            if not self.args.yes:
                exp = {"userspace": "the device will be read by this tool's user-space protocol code; the kernel storage "
                                    "stack never binds (CVE-2026-98232-class bugs are not reachable)",
                       "kernel": "the KERNEL storage stack will bind and parse device responses",
                       "vm": "the storage interface is handed to a VM; the host kernel storage stack never binds"}[mode]
                ans = input(f"\n{name} is rated {r['verdict']} (score {r['score']}). Imaging mode '{mode}': {exp}. "
                            "Only the storage interface is enabled. Proceed? [y/N] ").strip().lower()
                if ans != "y":
                    self.log("examiner declined imaging")
                    continue
            a = self.tracked[name]["attrs"]
            vid, pid = (a.get("idVendor") or "0000").lower(), (a.get("idProduct") or "0000").lower()
            ifaces = []
            try:
                self.authorize_device(name)          # configure first (needs the generic driver)
                time.sleep(1)
                if mode in ("userspace", "vm"):
                    self.guard_storage_drivers(vid, pid)
                ifaces = self.storage_interfaces(name)
                for ip in sorted((SYS_USB / name).glob(f"{name}:*")):
                    if rd(ip / "bInterfaceClass") != "08":
                        self.log(f"leaving interface {ip.name} (class {rd(ip / 'bInterfaceClass')}) UNAUTHORIZED")
                if mode == "kernel":
                    self.image_via_kernel(name, ifaces)
                elif mode == "vm":
                    self.image_via_vm(name, ifaces)
                else:
                    self.image_via_userspace(name, ifaces)
            finally:
                if mode in ("userspace", "vm"):
                    for iface_name, *_ in ifaces:   # close the door before lifting the guards
                        try:
                            wr(SYS_USB / iface_name / "authorized", 0)
                        except OSError:
                            pass
                self.release_guards()

    def image_via_userspace(self, name, ifaces):
        bot = [i for i in ifaces if i[3] == 0x50 and i[4] and i[5]]
        if not bot:
            self.log(f"no Bulk-Only (protocol 0x50) storage interface on {name} (UAS-only?): user-space imaging "
                     "impossible; use --imaging-mode vm", "ERROR")
            return
        iface_name, num, alt, _, ein, eout = bot[0]
        wr(SYS_USB / iface_name / "authorized", 1)          # authorized, deliberately NOT probed
        time.sleep(0.5)
        if not self.ensure_unbound(iface_name):
            time.sleep(0.5)
        a = snapshot(name)["attrs"]
        cmd = [sys.executable, str(HERE / "usb_bot_imager.py"), "--bus", a["busnum"], "--dev", a["devnum"],
               "--interface", str(num), "--ep-in", hex(ein), "--ep-out", hex(eout),
               "--out-dir", str(self.case / "evidence"), "--prefix", f"{self.args.case}_{name}"]
        if alt:
            cmd += ["--alt", str(alt)]
        if not self.args.verify_pass:
            cmd.append("--no-verify-pass")
        self.log("user-space imaging: " + " ".join(cmd))
        p = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=None, text=True)
        try:
            res = json.loads(p.stdout.strip().splitlines()[-1])
        except (ValueError, IndexError):
            self.log(f"imager failed (rc {p.returncode})", "ERROR")
            self.report["imaging"].append({"mode": "userspace", "usb_port": name, "error": f"imager rc {p.returncode}"})
            return
        self.report.setdefault("storage_protocol_findings", []).extend(
            {**f, "usb_port": name} for f in res.get("all_findings", []))
        for f in res.get("all_findings", []):
            self.log(f"   protocol [{f['severity']}] {f['finding']}", "WARN" if f["severity"] in ("HIGH", "CRITICAL") else "INFO")
        for lun in res.get("luns", []):
            img = Path(lun.get("image", ""))
            info = {"mode": "userspace-bot", "usb_port": name, **{k: v for k, v in lun.items() if k != "findings"}}
            if img.exists() and img.stat().st_size == 0:
                img.unlink()
                info["image"] = None
            elif img.exists() and lun.get("sha256"):
                (img.parent / (img.name + ".sha256")).write_text(f"{lun['sha256']}  {img.name}\n")
                (img.parent / (img.name + ".md5")).write_text(f"{lun['md5']}  {img.name}\n")
                info["image_file_sha256_ok"] = sha256_file(img) == lun["sha256"]
                self.log(f"LUN {lun['lun']}: {lun.get('size_bytes', 0):,} bytes sha256={lun['sha256']} "
                         f"file-verify={'MATCH' if info['image_file_sha256_ok'] else 'MISMATCH'} "
                         f"second-read={lun.get('second_read_match')}")
            if lun.get("skipped") or lun.get("error"):
                self.log(f"LUN {lun['lun']}: {lun.get('skipped') or lun.get('error')}", "WARN")
            self.report["imaging"].append(info)
        self.report["imaging_privileges_dropped"] = res.get("privileges_dropped")

    def image_via_vm(self, name, ifaces):
        for iface_name, *_ in ifaces:
            wr(SYS_USB / iface_name / "authorized", 1)       # authorized, NOT probed: free for usbfs/QEMU
            self.ensure_unbound(iface_name)
        a = snapshot(name)["attrs"]
        print(f"""
================ VM PASS-THROUGH IMAGING ================
The storage interface is authorized but no host driver is bound.
Attach the device to your disposable imaging VM, e.g.:

  qemu-system-x86_64 ... -device qemu-xhci -device usb-host,hostbus={a['busnum']},hostaddr={a['devnum']}
  (virt-manager: Add Hardware > USB Host Device > {a['idVendor']}:{a['idProduct']} bus {a['busnum']} dev {a['devnum']})

Inside the VM: image with dc3dd/dd, hash, copy the image out.
USB traffic is still being captured on the host for protocol analysis.
=========================================================""")
        input("Press Enter when the VM imaging is finished and the VM has released the device... ")
        self.report["imaging"].append({"mode": "vm-passthrough", "usb_port": name,
                                       "note": "imaged in VM by examiner; record VM-side hashes in case notes"})

    def image_via_kernel(self, name, ifaces):
        for iface_name, *_ in ifaces:
            self.log(f"authorizing + probing mass-storage interface {iface_name} (kernel driver will bind)")
            wr(SYS_USB / iface_name / "authorized", 1)
            self.probe(iface_name)
        sysfs = str((SYS_USB / name).resolve())
        blks, end = [], time.monotonic() + 30
        while time.monotonic() < end:
            self.safe_poll()
            blks = find_block_devices(sysfs)
            if blks and all(int(rd(f"/sys/block/{b}/size") or 0) > 0 for b in blks):
                break
            time.sleep(0.5)
        if not blks:
            self.log("no block device appeared within 30s", "WARN")
            return
        time.sleep(2)
        for b in blks:
            info = self.image_block(b, name)
            info["mode"] = "kernel"
            self.report["imaging"].append(info)

    # ---- post
    def analyze_capture(self):
        if not self.pcap.exists():
            return
        busnums = sorted({e.get("busnum") for e in self.events if e.get("busnum")})
        devnums = sorted({e.get("devnum") for e in self.events if e.get("devnum")})
        cmd = [sys.executable, str(HERE / "usb_pcap_analyze.py"), str(self.pcap),
               "--out", str(self.case / "pcap_analysis")]
        if busnums:
            cmd += ["--bus", ",".join(busnums)]
        if devnums:
            cmd += ["--addr", ",".join(devnums)]
        if busnums and devnums and not self.args.bus:
            cmd += ["--write-filtered", str(self.case / "evidence" / "usb_capture_suspect_only.pcapng")]
        self.log("analyzing USB capture: " + " ".join(cmd))
        subprocess.run(cmd, check=False)

    def write_report(self):
        self.report["finished_utc"] = utcnow()
        artifacts = {}
        for p in sorted((self.case / "evidence").glob("*")):
            if p.is_file() and not p.name.endswith((".sha256", ".md5")):
                artifacts[p.name] = sha256_file(p)
        self.report["artifact_sha256"] = artifacts
        (self.case / "triage_report.json").write_text(json.dumps(self.report, indent=2, default=str))

        L = [f"# USB Triage Report - {self.args.case}", "",
             f"- Examiner: {self.args.examiner or '-'}",
             f"- Claimed device type: {self.args.claimed}",
             f"- Host: {self.report['host']} (kernel {self.report['kernel']})",
             f"- Started: {self.report['started_utc']}  Finished: {self.report['finished_utc']}",
             f"- Notes: {self.args.notes or '-'}", ""]
        final = self.report["phases"][-1]["assessment"] if self.report["phases"] else {}
        L += ["## Verdict", ""]
        for name, r in final.items():
            L.append(f"### {name}: **{r['verdict']}** (score {r['score']}/100)")
            caps = ", ".join(k for k, v in r["capabilities"].items() if v) or "none"
            L.append(f"Capabilities: {caps}")
            L.append("")
            for f in r["findings"]:
                L.append(f"- [{f['severity']}] {f['finding']}")
            L.append("")
        L += ["## Devices observed", ""]
        for name, snaps in self.report["devices"].items():
            s = snaps[-1]
            a = s["attrs"]
            L.append(f"### {name}")
            L.append(f"- VID:PID `{a['idVendor']}:{a['idProduct']}` bcdDevice {a['bcdDevice']} USB {a['version']} speed {a['speed']} Mb/s")
            L.append(f"- Manufacturer `{a['manufacturer']}` Product `{a['product']}` Serial `{a['serial']}`")
            for ci, cfg in enumerate(s["parsed"]["configs"]):
                L.append(f"- Config {cfg['bConfigurationValue']}: {cfg['maxpower_mA']} mA, self_powered={cfg['self_powered']}, remote_wakeup={cfg['remote_wakeup']}")
                for it in cfg["interfaces"]:
                    eps = ", ".join(f"{e['address']} {e['type']} {e['dir']}" for e in it["endpoints"])
                    L.append(f"  - if{it['bInterfaceNumber']}.{it['bAlternateSetting']}: {describe_interface(it)} [{eps}]")
            L.append("")
        L += ["## Timeline", "", "| UTC | +s | event | port | identity |", "|---|---|---|---|---|"]
        for e in self.events:
            ident = f"{e.get('vid')}:{e.get('pid')} {e.get('product') or ''}" if e.get("vid") else ""
            L.append(f"| {e['t']} | {e['mono']} | {e['event']} | {e['name']} | {ident} |")
        L += ["", "## Host kernel exposure", ""]
        for e in self.report.get("host_kernel_exposure", []):
            L.append(f"- {e['cve']} ({e.get('name')}): **{e['status']}** - {e['detail']}")
        if self.report.get("storage_protocol_findings"):
            L += ["", "## Storage protocol findings (user-space imager)", ""]
            for f in self.report["storage_protocol_findings"][:200]:
                L.append(f"- [{f['severity']}] {f['finding']}" + (f" (CDB {f['cdb']})" if f.get("cdb") else ""))
        L += ["", f"## Imaging (mode: {self.args.imaging_mode}; privileges dropped: "
                  f"{self.report.get('imaging_privileges_dropped', 'n/a')})", ""]
        for im in self.report["imaging"]:
            L.append(f"- `{im.get('image', '-')}` {im.get('size_bytes', 0):,} bytes; sha256 `{im.get('sha256')}`; "
                     f"md5 `{im.get('md5')}`; bad sectors {im.get('bad_sectors', im.get('bad_blocks'))}; second-read match {im.get('second_read_match')}"
                     + (f"; ERROR {im['error']}" if im.get("error") else "")
                     + (f"; SKIPPED {im['skipped']}" if im.get("skipped") else ""))
        if not self.report["imaging"]:
            L.append("- not performed")
        L += ["", "## Artifacts (SHA-256)", ""] + [f"- `{k}` {v}" for k, v in artifacts.items()]
        L += ["", "See `pcap_analysis/` for USB traffic analysis and `udev_monitor.log` for raw kernel events.", "",
              "_Absence of findings does not prove a device is benign; firmware may be time- or host-triggered._"]
        (self.case / "triage_report.md").write_text("\n".join(L) + "\n")
        self.log(f"report written: {self.case / 'triage_report.md'}")

    def run(self):
        self.preflight()
        self.start_capture()
        try:
            if not self.wait_for_plug():
                return
            self.observe(self.args.pre_watch, "Phase A: unauthorized - descriptors only")
            self.assess_all("A-unauthorized")
            if self.args.configure or self.args.image:
                if self.root_port in self.tracked:
                    for name in sorted(self.tracked, key=len):
                        self.authorize_device(name)
                    time.sleep(1)
                    for name in sorted(self.tracked, key=len):
                        self.authorize_hub_interfaces(name)
                    self.observe(self.args.watch, "Phase B: configured, interfaces blocked")
                    self.assess_all("B-configured")
                else:
                    self.log("device disappeared before Phase B", "WARN")
            if self.args.image:
                self.do_imaging()
                if self.args.post_watch:
                    self.observe(self.args.post_watch, "post-imaging observation")
                self.assess_all("C-after-imaging")
            self.deauthorize()
            print("\n>>> You may now UNPLUG the suspect device. (waiting up to 60s for removal)\n")
            end = time.monotonic() + 60
            while time.monotonic() < end and self.tracked:
                self.safe_poll()
                time.sleep(0.2)
        finally:
            time.sleep(1)
            self.stop_capture()
            self.analyze_capture()
            self.write_report()


def main():
    from branding import HelpParser
    ap = HelpParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--case", required=True, help="case identifier (folder name)")
    ap.add_argument("--out", default=str(REPO / "cases"), help="output root (default: ./cases)")
    ap.add_argument("--examiner", default="")
    ap.add_argument("--notes", default="", help="free-text: where found, chain-of-custody ref, etc.")
    ap.add_argument("--claimed", default="storage",
                    choices=["storage", "cable", "keyboard", "mouse", "hid", "network", "serial",
                             "hub", "dock", "devboard", "phone", "unknown"],
                    help="what the device LOOKS like / claims to be (mismatches raise risk)")
    ap.add_argument("--bus", type=int, help="capture only usbmonN (put suspect on a dedicated bus); default all")
    ap.add_argument("--plug-timeout", type=int, default=300)
    ap.add_argument("--pre-watch", type=int, default=60, help="Phase A observation seconds (default 60)")
    ap.add_argument("--configure", action="store_true", help="run Phase B (SET_CONFIGURATION, interfaces blocked)")
    ap.add_argument("--watch", type=int, default=300, help="Phase B observation seconds (default 300)")
    ap.add_argument("--image", action="store_true", help="image mass-storage (implies --configure)")
    ap.add_argument("--imaging-mode", choices=["userspace", "kernel", "vm"], default="userspace",
                    help="userspace (default): Bulk-Only/SCSI spoken by a privilege-dropped user-space process, the "
                         "kernel storage stack never binds. vm: hand the interface to a VM. kernel: legacy usb-storage "
                         "+ block device (exposes host SCSI code; refused on kernels with known bugs)")
    ap.add_argument("--force-kernel-imaging", action="store_true",
                    help="allow --imaging-mode kernel even if the host kernel is known-vulnerable")
    ap.add_argument("--post-watch", type=int, default=60, help="observation after imaging (default 60)")
    ap.add_argument("--no-verify-pass", dest="verify_pass", action="store_false",
                    help="skip second full read of the device")
    ap.add_argument("--no-capture", action="store_true")
    ap.add_argument("-y", "--yes", action="store_true", help="don't prompt before imaging")
    args = ap.parse_args()
    Triage(args).run()


if __name__ == "__main__":
    main()
