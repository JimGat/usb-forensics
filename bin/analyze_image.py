#!/usr/bin/env python3
"""
analyze_image.py - Offline analysis of a USB storage image. Never executes, opens
or renders anything; never resolves or fetches URLs.

  1. Verify image hash (if a .sha256 sidecar exists), list partitions (mmls).
  2. Get the files out:
       default : The Sleuth Kit (tsk_recover) extracts allocated AND deleted
                 files in userland - the kernel never parses the (possibly
                 hostile) filesystem.
       --mount : loop-mount read-only, noexec,nosuid,nodev (needs root).
     Plus: full file listing incl. deleted entries, NTFS alternate data
     streams, MAC timeline (bodyfile + mactime).
  3. Expand nested containers (zip/7z/rar/iso/cab/vhd/...) to --depth levels;
     flag password-protected archives.
  4. Per file: SHA-256/MD5, true type vs extension, executables (PE/ELF/Mach-O),
     embedded executables, Office macros (VBA source extracted), XLM macro
     sheets, remote-template / external-relationship injection, DDE, OLE
     objects, RTF exploits, PDF JavaScript/actions, LNK/URL/SCF/desktop.ini
     (UNC credential-leak tricks), autorun.inf, scripts with suspicious
     commands, base64/PowerShell -enc blobs (decoded), RTLO / double
     extension filename tricks.
  5. ClamAV and YARA (if installed), bulk_extractor across the RAW image
     (finds URLs in deleted / unallocated / slack space).
  6. URL / domain / e-mail / UNC extraction from every file, inside
     zip/OOXML members, inflated PDF streams, decoded base64 - output
     DEFANGED ( hxxps://evil[.]com ).

Usage:  python3 bin/analyze_image.py cases/CASE-001/evidence/CASE-001_sdb.dd
"""
import argparse
import csv
import datetime as dt
import hashlib
import ipaddress
import json
import os
import re
import shutil
import subprocess
import sys
import zipfile
import zlib
from collections import defaultdict
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO / "bin"))
import scsi_checks as sc  # noqa: E402
SEV_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}

EXEC_EXT = {"exe", "dll", "scr", "com", "pif", "cpl", "msi", "msp", "msc", "sys", "drv", "ocx", "jar", "ps1", "psm1",
            "psd1", "vbs", "vbe", "js", "jse", "wsf", "wsh", "wsc", "hta", "bat", "cmd", "lnk", "url", "scf", "reg",
            "inf", "appx", "msix", "appref-ms", "application", "gadget", "xll", "xlam", "docm", "dotm", "xlsm", "xltm",
            "pptm", "potm", "ppam", "sldm", "sh", "bash", "py", "pyw", "pl", "rb", "elf", "apk", "dmg", "pkg", "app",
            "command", "desktop", "library-ms", "searchconnector-ms", "settingcontent-ms", "chm", "iqy", "slk", "one",
            "website", "diagcab", "msh", "mshxml", "ins", "isp", "jnlp", "vhd", "vhdx", "iso", "img"}
# NTFS alternate data streams
ADS_MAX_BYTES = 512 << 20          # extract at most this much per stream (flagged if larger)
ADS_BENIGN = {                     # stream names routinely written by Windows / common apps
    "smartscreen", "encryptable", "favicon", "ms-properties", "com.dropbox.attributes",
    "com.dropbox.attrs", "afp_afpinfo", "afp_resource", "win32app_1", "oecustomproperty",
    "{4c8cc155-6c1e-11d1-8e41-00c04fb9386d}", "\x05summaryinformation", "\x05documentsummaryinformation",
}
SCRIPT_EXT = {"ps1", "psm1", "psd1", "vbs", "vbe", "js", "jse", "wsf", "wsh", "wsc", "hta", "bat", "cmd", "sh", "bash",
              "py", "pyw", "pl", "rb", "html", "htm", "svg", "xml", "xsl", "sct", "inf", "reg", "txt", "command",
              "desktop", "applescript", "php", "asp", "aspx", "jsp", "iqy", "slk", "csv", "mht", "mhtml", "url",
              "scf", "ini", "lnk", "library-ms", "searchconnector-ms", "settingcontent-ms", "json", "md", "conf"}
DOC_LIKE_EXT = {"pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "rtf", "txt", "jpg", "jpeg", "png", "gif", "bmp",
                "mp3", "mp4", "avi", "mov", "wav", "csv", "odt", "ods", "zip"}

SUSPICIOUS_CODE = [
    (r"(?i)powershell(\.exe)?[^\n]{0,80}-(e|en|enc|enco|encodedcommand)\b", "PowerShell encoded command"),
    (r"(?i)-w(indowstyle)?\s+h(idden)?\b", "hidden window"),
    (r"(?i)\b(iex|invoke-expression)\b", "Invoke-Expression"),
    (r"(?i)(new-object\s+(system\.)?net\.webclient|downloadstring|downloadfile|downloaddata)", "web download (PowerShell/.NET)"),
    (r"(?i)invoke-(webrequest|restmethod)|\biwr\b|start-bitstransfer", "web download (PowerShell)"),
    (r"(?i)frombase64string|\[convert\]::", "base64 decoding"),
    (r"(?i)\b(certutil)(\.exe)?\b[^\n]{0,60}(-urlcache|-decode|-f)", "certutil download/decode LOLBin"),
    (r"(?i)\bbitsadmin\b", "bitsadmin LOLBin"),
    (r"(?i)\bmshta(\.exe)?\b", "mshta LOLBin"),
    (r"(?i)\bregsvr32(\.exe)?\b[^\n]{0,80}/i:", "regsvr32 squiblydoo"),
    (r"(?i)\brundll32(\.exe)?\b", "rundll32"),
    (r"(?i)wscript\.shell|shell\.application|createobject\(", "COM object / shell execution"),
    (r"(?i)msxml2\.(server)?xmlhttp|winhttp\.winhttprequest|urldownloadtofile", "HTTP from script/VBA"),
    (r"(?i)adodb\.stream", "ADODB.Stream (dropper)"),
    (r"(?i)set-mppreference|add-mppreference|disablerealtimemonitoring", "Defender tampering"),
    (r"(?i)vssadmin[^\n]{0,40}delete|wbadmin[^\n]{0,40}delete|bcdedit[^\n]{0,40}recoveryenabled", "shadow-copy/backup deletion (ransomware)"),
    (r"(?i)\bschtasks\b[^\n]{0,40}/create|\\currentversion\\run\b", "persistence (scheduled task / Run key)"),
    (r"(?i)\bnet\s+user\b[^\n]{0,40}/add|\bnet\s+localgroup\b[^\n]{0,40}administrators", "account creation"),
    (r"(?i)virtualalloc|writeprocessmemory|createremotethread|rtlmovememory", "process injection API"),
    (r"(?i)\bbash\s+-i\b|/dev/tcp/|\bnc(at)?\b[^\n]{0,30}-e\b|mkfifo", "reverse shell"),
    (r"(?i)curl[^\n]{0,100}\|\s*(ba)?sh|wget[^\n]{0,100}\|\s*(ba)?sh", "download-and-execute pipe"),
    (r"(?i)\bosascript\b|do shell script", "AppleScript execution"),
    (r"(?i)eval\s*\(\s*(atob|unescape|string\.fromcharcode)", "obfuscated JavaScript eval"),
    (r"(?i)strreverse|chrw?\(\s*\d+\s*\)\s*&\s*chrw?\(", "VBA string obfuscation"),
    (r"(?i)\b(auto_?open|autoexec|document_open|workbook_open|autoclose|document_close)\b", "auto-executing macro entry point"),
    (r"(?m)^\s*ATTACKMODE\s+\w+|^\s*(QUACK|Q)\s+(STRING|GUI|DELAY)\b", "Bash Bunny / Key Croc payload (ATTACKMODE/QUACK)"),
    (r"(?ms)^\s*DELAY\s+\d+\s*$.*^\s*STRING\s+\S", "DuckyScript keystroke-injection payload"),
    (r"(?m)^\s*(GUI|WINDOWS)\s+r\s*$", "DuckyScript Win+R"),
]
SUSPICIOUS_CODE = [(re.compile(p), d) for p, d in SUSPICIOUS_CODE]

# ----- URL extraction --------------------------------------------------------
URL_RE = re.compile(r"(?i)\b(?:https?|hxxps?|ftps?|sftp|smb|wss?|file)://[^\s\"'<>\x00-\x1f\x7f\\^`{|}]{2,2000}")
WWW_RE = re.compile(r"(?i)(?<![\w./@-])www\.[a-z0-9-]+(?:\.[a-z0-9-]+)+(?:[/?#][^\s\"'<>\x00-\x1f\\^`{|}]*)?")
UNC_RE = re.compile(r"\\\\([A-Za-z0-9][A-Za-z0-9.-]{0,252}[A-Za-z0-9])(?:@SSL)?(?:@\d{1,5})?\\[^\s\"'<>\x00-\x1f\\]{1,200}")
EMAIL_RE = re.compile(r"(?i)\b[a-z0-9._%+-]{1,64}@[a-z0-9-]+(?:\.[a-z0-9-]+)*\.[a-z]{2,24}\b")
UTF16_RUN = re.compile(rb"(?:[\x09\x0a\x0d\x20-\x7e]\x00){6,}")
B64_RE = re.compile(rb"[A-Za-z0-9+/]{200,}={0,2}")
HOST_RE = re.compile(r"^(?=.{4,253}$)(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9])?\.)+(?:[a-z]{2,24}|xn--[a-z0-9-]{1,59})$")

NAMESPACE_HOSTS = {
    "schemas.openxmlformats.org", "schemas.microsoft.com", "www.w3.org", "w3.org", "purl.org", "ns.adobe.com",
    "schemas.xmlsoap.org", "xml.org", "www.xml.org", "openoffice.org", "www.openoffice.org", "ns.microsoft.com",
    "schemas.android.com", "iptc.org", "ns.useplus.org", "cipa.jp", "www.iec.ch", "json-schema.org", "xmlns.com",
    "docs.oasis-open.org", "www.oasis-open.org", "relaxng.org", "www.idpf.org", "creativecommons.org",
    "www.inkscape.org", "inkscape.org", "sodipodi.sourceforge.net", "dublincore.org", "schema.org", "ogp.me",
    "www.apple.com", "www.color.org", "ns.google.com", "schemas.libreoffice.org", "www.libreoffice.org",
    "www.mozilla.org", "www.microsoft.com", "go.microsoft.com", "aka.ms", "www.adobe.com"}
PKI_HINTS = ("crl", "ocsp", "cacerts", "pki", "certificates", "certs.", "aia.")


def defang_host(h):
    return h.replace(".", "[.]")


def defang_url(u):
    i = u.find("://")
    if i < 0:
        return u.replace(".", "[.]")
    scheme, rest = u[:i].lower(), u[i + 3:]
    scheme = {"http": "hxxp", "https": "hxxps", "ftp": "fxp", "ftps": "fxps", "hxxp": "hxxp", "hxxps": "hxxps"}.get(
        scheme, scheme + "[:]")
    m = re.match(r"([^/?#]*)(.*)", rest, re.S)
    netloc, tail = m.group(1), m.group(2)
    return f"{scheme}://{netloc.replace('.', '[.]').replace('@', '[@]')}{tail}"


def valid_host(h):
    try:
        ip = ipaddress.ip_address(h.strip("[]"))
        return not ip.is_unspecified
    except ValueError:
        return bool(HOST_RE.match(h))


def categorize(host, path=""):
    if host in NAMESPACE_HOSTS:
        return "namespace/vendor-boilerplate"
    if any(host.startswith(p) or f".{p}" in host for p in PKI_HINTS) or path.lower().endswith((".crl", ".crt", ".p7c")):
        return "pki/certificate"
    try:
        ip = ipaddress.ip_address(host.strip("[]"))
        return "private-ip" if ip.is_private or ip.is_loopback or ip.is_link_local else "public-ip"
    except ValueError:
        pass
    return "of-interest"


class IOCs:
    def __init__(self):
        self.urls = {}        # url -> {count, sources set, methods set}
        self.emails = {}
        self.unc = {}

    @staticmethod
    def _add(d, key, src, method):
        e = d.setdefault(key, {"count": 0, "sources": [], "methods": set()})
        e["count"] += 1
        if src not in e["sources"] and len(e["sources"]) < 10:
            e["sources"].append(src)
        e["methods"].add(method)

    def scan_text(self, text, src, method):
        for m in URL_RE.finditer(text):
            self._add_url(m.group(0), src, method)
        for m in WWW_RE.finditer(text):
            self._add_url("http://" + m.group(0), src, method + "+www")
        for m in UNC_RE.finditer(text):
            self._add(self.unc, m.group(0)[:300], src, method)
        for m in EMAIL_RE.finditer(text):
            em = m.group(0).lower()
            if valid_host(em.split("@", 1)[1]):
                self._add(self.emails, em, src, method)

    def _add_url(self, u, src, method):
        u = u.rstrip(".,;:!?)]}'\"*>")
        u = re.sub(r"(?i)^hxxp", "http", u)
        try:
            from urllib.parse import urlsplit
            sp = urlsplit(u)
            host = (sp.hostname or "").lower().strip(".")
        except ValueError:
            return
        if not host or not valid_host(host):
            return
        self._add(self.urls, u, src, method)

    def scan_bytes(self, data, src, method="raw"):
        if not data:
            return
        self.scan_text(data.decode("latin-1"), src, method)
        if b"\x00" in data[:1 << 20] or len(data) < (1 << 20):
            for m in UTF16_RUN.finditer(data):
                self.scan_text(m.group(0).decode("utf-16le", "ignore"), src, method + "/utf16")

    def write(self, out):
        rows = []
        dom = defaultdict(lambda: {"count": 0, "urls": 0, "category": None, "sources": set()})
        from urllib.parse import urlsplit
        for u, e in self.urls.items():
            sp = urlsplit(u)
            host = (sp.hostname or "").lower().strip(".")
            cat = categorize(host, sp.path)
            rows.append({"defanged_url": defang_url(u), "defanged_domain": defang_host(host), "category": cat,
                         "count": e["count"], "methods": ";".join(sorted(e["methods"])),
                         "sources": " | ".join(e["sources"])})
            d = dom[host]
            d["count"] += e["count"]
            d["urls"] += 1
            d["category"] = cat
            d["sources"].update(e["sources"][:3])
        for unc, e in self.unc.items():
            mm = UNC_RE.match(unc)
            if not mm:
                continue
            host = mm.group(1).lower()
            d = dom[host]
            d["count"] += e["count"]
            d["category"] = d["category"] or ("unc-host" if "." not in host else categorize(host))
            d["sources"].update(e["sources"][:3])
        rows.sort(key=lambda r: (r["category"] != "of-interest", -r["count"], r["defanged_url"]))
        with open(out / "urls_defanged.csv", "w", newline="") as f:
            w = csv.DictWriter(f, fieldnames=["defanged_url", "defanged_domain", "category", "count", "methods", "sources"])
            w.writeheader()
            w.writerows(rows)
        doms = sorted(dom.items(), key=lambda kv: (kv[1]["category"] != "of-interest", -kv[1]["count"], kv[0]))
        with open(out / "domains_defanged.csv", "w", newline="") as f:
            w = csv.writer(f)
            w.writerow(["defanged_domain", "category", "occurrences", "distinct_urls", "example_sources"])
            for h, d in doms:
                w.writerow([defang_host(h), d["category"], d["count"], d["urls"], " | ".join(sorted(d["sources"])[:3])])
        interest = [defang_host(h) for h, d in doms if d["category"] in ("of-interest", "public-ip", "unc-host")]
        (out / "domains_of_interest.txt").write_text("\n".join(interest) + ("\n" if interest else ""))
        (out / "emails_defanged.txt").write_text(
            "\n".join(f"{e.replace('@', '[@]').replace('.', '[.]')}\t{v['count']}\t{' | '.join(v['sources'][:3])}"
                      for e, v in sorted(self.emails.items())) + "\n")
        (out / "unc_paths_defanged.txt").write_text(
            "\n".join(f"{u.replace('.', '[.]')}\t{v['count']}\t{' | '.join(v['sources'][:3])}"
                      for u, v in sorted(self.unc.items())) + "\n")
        return {"urls": len(rows), "domains": len(dom), "domains_of_interest": len(interest),
                "emails": len(self.emails), "unc_paths": len(self.unc)}


# ----- helpers -----------------------------------------------------------------

def run(cmd, **kw):
    try:
        return subprocess.run(cmd, capture_output=True, text=True, errors="replace", **kw)
    except FileNotFoundError:
        return subprocess.CompletedProcess(cmd, 127, "", f"{cmd[0]}: not found")


def hash_file(path):
    s, m = hashlib.sha256(), hashlib.md5()
    with open(path, "rb") as f:
        for b in iter(lambda: f.read(4 << 20), b""):
            s.update(b)
            m.update(b)
    return s.hexdigest(), m.hexdigest()


def magic_type(head):
    if head[:2] == b"MZ":
        off = int.from_bytes(head[0x3C:0x40], "little") if len(head) >= 0x40 else 0
        if 0 < off < len(head) - 4 and head[off:off + 4] == b"PE\x00\x00":
            return "pe"
        return "mz"
    sigs = [(b"\x7fELF", "elf"), (b"\xcf\xfa\xed\xfe", "macho"), (b"\xce\xfa\xed\xfe", "macho"),
            (b"\xca\xfe\xba\xbe", "macho-fat/java-class"), (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", "ole"),
            (b"PK\x03\x04", "zip"), (b"%PDF", "pdf"), (b"{\\rt", "rtf"), (b"L\x00\x00\x00\x01\x14\x02\x00", "lnk"),
            (b"7z\xbc\xaf\x27\x1c", "7z"), (b"Rar!\x1a\x07", "rar"), (b"\x1f\x8b", "gzip"), (b"MSCF", "cab"),
            (b"ITSF", "chm"), (b"conectix", "vhd"), (b"vhdxfile", "vhdx"), (b"\xfd7zXZ\x00", "xz"), (b"BZh", "bzip2"),
            (b"\x89PNG", "png"), (b"\xff\xd8\xff", "jpeg"), (b"GIF8", "gif"), (b"#!", "script-shebang"),
            (b"dex\n", "android-dex"), (b"\xe4\x52\x5c\x7b\x8c\xd8\xa7\x4d", "onenote")]
    for sig, name in sigs:
        if head.startswith(sig):
            return name
    if len(head) > 0x8006 and head[0x8001:0x8006] == b"CD001":
        return "iso9660"
    low = head[:2048].lower().lstrip(b"\xef\xbb\xbf \r\n\t")
    if low.startswith((b"<html", b"<!doctype html", b"<hta:", b"<script")) or b"<hta:application" in low:
        return "html"
    if low.startswith(b"<svg") or (low.startswith(b"<?xml") and b"<svg" in low):
        return "svg"
    if low.startswith(b"<?xml"):
        return "xml"
    return "unknown"


def pe_info(data):
    try:
        off = int.from_bytes(data[0x3C:0x40], "little")
        machine = int.from_bytes(data[off + 4:off + 6], "little")
        ts = int.from_bytes(data[off + 8:off + 12], "little")
        chars = int.from_bytes(data[off + 22:off + 24], "little")
        opt = off + 24
        magic = int.from_bytes(data[opt:opt + 2], "little")
        dd = opt + (96 if magic == 0x10B else 112)
        sec_size = int.from_bytes(data[dd + 4 * 8 + 4:dd + 4 * 8 + 8], "little")
        clr_size = int.from_bytes(data[dd + 14 * 8 + 4:dd + 14 * 8 + 8], "little")
        return {"machine": {0x14c: "x86", 0x8664: "x64", 0xaa64: "arm64", 0x1c0: "arm"}.get(machine, hex(machine)),
                "compile_time_utc": dt.datetime.fromtimestamp(ts, dt.timezone.utc).isoformat() if ts else None,
                "dll": bool(chars & 0x2000), "has_authenticode_signature": sec_size > 0, "dotnet": clr_size > 0,
                "pe32plus": magic == 0x20B}
    except Exception:
        return {}


def ovba_decompress(data, start):
    """MS-OVBA compressed container decompression (VBA module source)."""
    if start >= len(data) or data[start] != 1:
        return b""
    out, pos = bytearray(), start + 1
    while pos + 2 <= len(data):
        hdr = int.from_bytes(data[pos:pos + 2], "little")
        if (hdr >> 12) & 0x7 != 0b011:
            break
        size = (hdr & 0x0FFF) + 3
        compressed = hdr & 0x8000
        pos += 2
        end = min(pos + size - 2, len(data))
        cstart = len(out)
        if not compressed:
            out += data[pos:pos + 4096]
            pos += 4096
            continue
        while pos < end:
            flags = data[pos]
            pos += 1
            for bit in range(8):
                if pos >= end:
                    break
                if not (flags >> bit) & 1:
                    out.append(data[pos])
                    pos += 1
                else:
                    if pos + 2 > end:
                        pos = end
                        break
                    tok = int.from_bytes(data[pos:pos + 2], "little")
                    pos += 2
                    diff = len(out) - cstart
                    bc = max((diff - 1).bit_length(), 4) if diff > 0 else 4
                    off = (tok >> (16 - bc)) + 1
                    length = (tok & (0xFFFF >> bc)) + 3
                    if off > len(out):
                        return bytes(out)
                    for _ in range(length):
                        out.append(out[-off])
        pos = end
    return bytes(out)


def extract_vba(blob):
    mods, seen = [], set()
    for m in re.finditer(rb"\x00Attribut", blob):
        start = m.start() - 3
        if start < 0 or blob[start] != 1:
            continue
        src = ovba_decompress(blob, start)
        if b"Attribute VB_" in src[:2000]:
            txt = src.decode("latin-1")
            h = hashlib.md5(src).hexdigest()
            if h not in seen:
                seen.add(h)
                name = re.search(r'Attribute VB_Name = "([^"]+)"', txt)
                mods.append((name.group(1) if name else f"module_{len(mods)}", txt))
    return mods


# ----- analyzer ----------------------------------------------------------------

class ImageAnalyzer:
    def __init__(self, a):
        self.a = a
        self.image = Path(a.image).resolve()
        self.out = Path(a.out or (str(self.image) + "_analysis")).resolve()
        if self.out.exists() and any(self.out.iterdir()) and not a.force:
            sys.exit(f"{self.out} exists and is not empty (use --force)")
        self.out.mkdir(parents=True, exist_ok=True)
        self.files_dir = self.out / "extracted"
        self.findings = []
        self.inventory = []
        self.iocs = IOCs()
        self.meta = {"image": str(self.image), "started_utc": dt.datetime.now(dt.timezone.utc).isoformat(),
                     "mode": "mount" if a.mount else "tsk-extract", "partitions": [], "tools": {}}
        self.mounts, self.loopdev = [], None
        self.roots = []   # (dir, label)
        self.ads_files = {}  # extracted ADS file -> (host path, stream name, on deleted file)

    def log(self, msg):
        print(f"[*] {msg}", flush=True)

    def finding(self, sev, cat, path, msg, **extra):
        self.findings.append({"severity": sev, "category": cat, "path": str(path), "finding": msg, **extra})

    # --- stage 1
    def verify_and_partitions(self):
        self.log("hashing image")
        sha, md5 = hash_file(self.image)
        self.meta.update(sha256=sha, md5=md5, size=self.image.stat().st_size)
        side = Path(str(self.image) + ".sha256")
        if side.exists():
            exp = side.read_text().split()[0]
            self.meta["sha256_matches_sidecar"] = exp == sha
            if exp != sha:
                self.finding("CRITICAL", "integrity", self.image, f"image SHA-256 {sha} != sidecar {exp}")
        r = run(["mmls", str(self.image)])
        (self.out / "mmls.txt").write_text(r.stdout + r.stderr)
        parts = []
        for line in r.stdout.splitlines():
            m = re.match(r"^\s*\d+:\s+(\S+)\s+(\d+)\s+(\d+)\s+(\d+)\s+(.*)$", line)
            if not m or m.group(1).startswith("Meta") or re.search(r"Unallocated|Table|Header", m.group(5)):
                continue
            parts.append({"slot": m.group(1), "start": int(m.group(2)), "length": int(m.group(4)), "desc": m.group(5)})
        if not parts:
            parts = [{"slot": "none", "start": 0, "length": self.meta["size"] // 512, "desc": "no partition table (superfloppy)"}]
        for p in parts:
            fs = run(["fsstat", "-o", str(p["start"]), str(self.image)])
            m = re.search(r"File System Type:\s*(.+)", fs.stdout)
            p["fs"] = m.group(1).strip() if m else None
            (self.out / f"fsstat_p{p['start']}.txt").write_text(fs.stdout + fs.stderr)
            m = re.search(r"Volume Label.*?:\s*(.*)", fs.stdout)
            p["label"] = m.group(1).strip() if m else None
            for sev, msg in sc.check_id_string(f"volume label (partition @{p['start']})", p["label"]):
                self.finding(sev, "label-injection", self.image, msg)
        for p in parts:
            for sev, msg in sc.check_id_string(f"partition name/description @{p['start']}", p["desc"], 72):
                self.finding(sev, "label-injection", self.image, msg)
        self.meta["partitions"] = parts
        fsparts = [p for p in parts if p["fs"]]
        if len(fsparts) > 1:
            self.finding("LOW", "layout", self.image, f"{len(fsparts)} filesystems on one device: "
                         + ", ".join(f"{p['fs']}@{p['start']}" for p in fsparts))
        for p in parts:
            if not p["fs"]:
                self.finding("LOW", "layout", self.image, f"partition at sector {p['start']} ({p['desc']}) has no "
                             "recognized filesystem - hidden/encrypted/raw data? (covered by bulk_extractor)")
        return fsparts

    # --- stage 2
    def tsk_extract(self, parts):
        for p in parts:
            off = str(p["start"])
            base = self.files_dir / f"p{p['start']}"
            for kind, flags in (("allocated", ["-a"]), ("deleted", [])):
                d = base / kind
                d.mkdir(parents=True, exist_ok=True)
                self.log(f"tsk_recover {kind} from partition @{off} ({p['fs']})")
                r = run(["tsk_recover", *flags, "-o", off, str(self.image), str(d)])
                (self.out / f"tsk_recover_p{off}_{kind}.log").write_text(r.stdout + r.stderr)
                self.roots.append((d, f"p{off}/{kind}"))
            self.listing(p)

    def listing(self, p):
        off = str(p["start"])
        r = run(["fls", "-r", "-p", "-o", off, str(self.image)])
        (self.out / f"file_listing_p{off}.txt").write_text(r.stdout + r.stderr)
        deleted = [l for l in r.stdout.splitlines() if re.match(r"^\S+\s+\*", l)]
        if deleted:
            self.finding("INFO", "deleted", f"p{off}", f"{len(deleted)} deleted entries (see file_listing_p{off}.txt)")
        self.extract_ads(r.stdout, off)
        body = run(["fls", "-r", "-m", "/", "-o", off, str(self.image)])
        bf = self.out / f"bodyfile_p{off}.txt"
        bf.write_text(body.stdout)
        tl = run(["mactime", "-b", str(bf), "-d", "-y"])
        (self.out / f"timeline_p{off}.csv").write_text(tl.stdout)

    def extract_ads(self, fls_out, off):
        """NTFS alternate data streams (ADS): a second, invisible content stream attached to a file or
        directory ("notes.txt:payload.exe"). Explorer and `dir` don't show them, and they survive copying
        between NTFS volumes, which makes them a classic place to hide payloads, scripts or exfil data.
        Each stream is extracted with icat and then goes through the FULL per-file pipeline (type,
        executables, scripts, macros, AV/YARA, URLs) as its own file under <out>/ads/."""
        ads_dir = self.out / "ads" / f"p{off}"
        n = 0
        for line in fls_out.splitlines():
            # NTFS entries look like: "r/r 64-128-5:\tdir/file.txt:streamname" ("* " marks deleted)
            m = re.match(r"^\S+\s+(\*\s+)?(\d+-\d+-\d+)(?:\([^)]*\))?:\s+(.*)$", line)
            if not m or ":" not in m.group(3).rsplit("/", 1)[-1]:
                continue
            deleted, inode = bool(m.group(1)), m.group(2)
            path, stream = m.group(3).rsplit(":", 1)
            if stream.startswith("$"):        # NTFS metadata attributes, not user streams
                continue
            n += 1
            ads_dir.mkdir(parents=True, exist_ok=True)
            safe = lambda s: re.sub(r"[^\w.-]", "_", s)
            # keep the stream's own name last so its extension (e.g. payload.exe) drives the checks
            dest = ads_dir / f"{safe(path)[:120]}__ADS{n}__{safe(stream)[:80]}"
            size, truncated = 0, False
            with open(dest, "wb") as out, subprocess.Popen(["icat", "-o", off, str(self.image), inode],
                                                           stdout=subprocess.PIPE, stderr=subprocess.DEVNULL) as pr:
                while chunk := pr.stdout.read(1 << 20):
                    if size + len(chunk) > ADS_MAX_BYTES:
                        out.write(chunk[:ADS_MAX_BYTES - size]); size = ADS_MAX_BYTES; truncated = True
                        pr.kill()
                        break
                    out.write(chunk); size += len(chunk)
            self.ads_files[str(dest)] = (path, stream, deleted)
            where = f"{path}:{stream}" + (" (on a DELETED file)" if deleted else "")
            low = stream.lower()
            if truncated:
                self.finding("MEDIUM", "ntfs-ads", path, f"alternate data stream '{stream}' larger than "
                             f"{ADS_MAX_BYTES >> 20} MB - only the first part extracted (icat it manually)")
            if low == "zone.identifier":
                self.zone_identifier(dest, path)
            elif low in ADS_BENIGN:
                self.finding("INFO", "ntfs-ads", path, f"alternate data stream '{stream}' ({size} bytes, "
                             "commonly created by Windows/apps)")
            else:
                with open(dest, "rb") as f:
                    head = f.read(0x8010)
                typ = magic_type(head)
                if typ in ("pe", "mz", "elf", "macho", "macho-fat/java-class", "android-dex"):
                    self.finding("HIGH", "ntfs-ads", where, f"EXECUTABLE ({typ.upper()}) hidden in an NTFS alternate "
                                 f"data stream ({size} bytes) - runnable via e.g. wmic/start/rundll32 on the stream")
                elif typ in ("zip", "7z", "rar", "ole", "pdf", "rtf", "lnk", "script-shebang", "html"):
                    self.finding("HIGH", "ntfs-ads", where, f"{typ} content hidden in an NTFS alternate data stream "
                                 f"({size} bytes)")
                else:
                    self.finding("MEDIUM", "ntfs-ads", where, f"non-standard alternate data stream ({size} bytes, "
                                 f"type {typ}) - hidden from Explorer/dir; inspect ads/{dest.name}")
        if n:
            self.roots.append((ads_dir, f"p{off}/ads"))
            self.finding("INFO", "ntfs-ads", f"p{off}", f"{n} alternate data stream(s) extracted to ads/p{off}/ "
                         "and analyzed like regular files")

    def zone_identifier(self, dest, path):
        """Mark-of-the-Web: where a file came from (ZoneId 3 = Internet), incl. HostUrl/ReferrerUrl."""
        txt = dest.read_bytes()[:65536].decode("utf-8", "replace")
        if "\x00" in txt:
            txt = dest.read_bytes()[:65536].decode("utf-16", "replace")
        kv = dict(re.findall(r"(?im)^\s*(ZoneId|HostUrl|ReferrerUrl|LastWriterPackageFamilyName)\s*=\s*(.+?)\s*$", txt))
        zone = {"0": "local machine", "1": "intranet", "2": "trusted", "3": "Internet", "4": "restricted"}.get(
            kv.get("ZoneId", ""), kv.get("ZoneId", "?"))
        urls = "; ".join(f"{k}={defang_url(v)}" for k, v in kv.items() if k.endswith("Url"))
        self.finding("LOW" if zone == "Internet" else "INFO", "provenance", path,
                     f"Mark-of-the-Web: downloaded from zone {zone}" + (f" ({urls})" if urls else ""))

    def mount_image(self, parts):
        if os.geteuid() != 0:
            sys.exit("--mount needs root")
        r = run(["losetup", "-r", "-f", "--show", "-P", str(self.image)])
        if r.returncode:
            sys.exit("losetup failed: " + r.stderr)
        self.loopdev = r.stdout.strip()
        self.log(f"attached read-only {self.loopdev}")
        import time
        time.sleep(1)
        devs = sorted(Path("/dev").glob(Path(self.loopdev).name + "p*")) or [Path(self.loopdev)]
        for dev in devs:
            mp = self.out / "mnt" / dev.name
            mp.mkdir(parents=True, exist_ok=True)
            for opts in ("ro,noexec,nosuid,nodev,noatime,norecovery", "ro,noexec,nosuid,nodev,noatime"):
                if run(["mount", "-o", opts, str(dev), str(mp)]).returncode == 0:
                    self.mounts.append(mp)
                    self.roots.append((mp, f"mount/{dev.name}"))
                    self.log(f"mounted {dev} at {mp} ({opts})")
                    break
            else:
                self.log(f"could not mount {dev}")
        for p in parts:
            self.listing(p)

    def cleanup(self):
        for mp in self.mounts:
            run(["umount", str(mp)])
        if self.loopdev:
            run(["losetup", "-d", self.loopdev])

    # --- stage 3/4
    def walk(self):
        queue = [(d, lbl, 0) for d, lbl in self.roots]
        seen_hash = {}
        while queue:
            root, label, depth = queue.pop(0)
            for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
                for fn in filenames:
                    p = Path(dirpath) / fn
                    try:
                        st = os.lstat(p)
                    except OSError:
                        continue
                    if not os.path.isfile(p) or os.path.islink(p):
                        continue
                    rel = f"{label}/{p.relative_to(root)}"
                    nested = self.scan_file(p, rel, st, seen_hash, depth)
                    if nested and depth < self.a.depth:
                        queue.append((nested, f"{rel}!", depth + 1))

    def scan_file(self, p, rel, st, seen_hash, depth):
        try:
            sha, md5 = hash_file(p)
        except OSError as e:
            self.finding("LOW", "io", rel, f"unreadable: {e}")
            return None
        with open(p, "rb") as f:
            data = f.read(self.a.max_scan_mb << 20)
        typ = magic_type(data[:0x8010])
        name = p.name
        ext = name.rsplit(".", 1)[-1].lower() if "." in name else ""
        self.inventory.append({"path": rel, "size": st.st_size, "sha256": sha, "md5": md5, "type": typ, "ext": ext,
                               "mtime_utc": dt.datetime.fromtimestamp(st.st_mtime, dt.timezone.utc).isoformat(),
                               "deleted": "/deleted/" in rel, "nested_depth": depth})
        self.check_name(rel, name, ext, typ)
        if sha in seen_hash:
            if typ in ("pe", "mz", "elf", "macho"):
                self.finding("MEDIUM", "executable", rel, f"{typ.upper()} executable, identical to {seen_hash[sha]}")
            return None
        seen_hash[sha] = rel

        # URL / IOC extraction (raw + utf16)
        self.iocs.scan_bytes(data, rel)
        if st.st_size > len(data):
            self.stream_iocs(p, rel, len(data))

        if typ in ("pe", "mz", "elf", "macho", "macho-fat/java-class", "android-dex"):
            info = pe_info(data) if typ == "pe" else {}
            sev = "HIGH" if ext in DOC_LIKE_EXT or ext == "" else "MEDIUM"
            self.finding(sev, "executable", rel, f"{typ.upper()} executable (ext .{ext or 'none'})", details=info, sha256=sha)
        else:
            idx = data.find(b"This program cannot be run in DOS mode")
            if idx < 0:
                idx = data.find(b"This program must be run under Win32")
            if idx > 0x4E:
                self.finding("HIGH", "embedded-exe", rel, f"embedded Windows executable stub at offset ~{idx - 0x4E} inside {typ}",
                             sha256=sha)
        if typ in ("png", "jpeg", "gif") and b"PK\x03\x04" in data[16:]:
            self.finding("MEDIUM", "polyglot", rel, f"{typ} contains an embedded ZIP (polyglot / appended data)")

        if typ == "zip":
            nested = self.check_zip(p, rel, ext, sha)
            if nested:
                return nested
        if typ == "ole" or ext in ("doc", "xls", "ppt", "msg", "dot", "xlt", "pps"):
            self.check_ole(p, rel, data, ext)
        if typ == "rtf":
            self.check_rtf(rel, data)
        if typ == "pdf":
            self.check_pdf(p, rel, data)
        if typ == "lnk" or ext == "lnk":
            self.check_lnk(rel, data)
        if typ == "onenote":
            self.finding("MEDIUM", "onenote", rel, "OneNote file - common 2023+ malware lure with embedded scripts")
        low = name.lower()
        if low == "autorun.inf":
            self.check_autorun(rel, data)
        if ext in ("url", "scf", "library-ms", "searchconnector-ms", "website") or low == "desktop.ini":
            self.check_shortcut_file(rel, data, ext)
        head = data[:4096]
        is_text = bool(head) and sum(32 <= c < 127 or c in (9, 10, 13) for c in head) / len(head) > 0.9
        if ext in SCRIPT_EXT or typ in ("script-shebang", "html", "svg", "xml") or (typ == "unknown" and is_text):
            self.check_script(rel, data, ext, typ)
        if self.a.depth and (typ in ("7z", "rar", "gzip", "cab", "iso9660", "vhd", "vhdx", "xz", "bzip2", "chm")
                             or ext in ("iso", "img", "vhd", "vhdx", "wim", "tar", "tgz", "msi")):
            if typ in ("iso9660", "vhd", "vhdx") or ext in ("iso", "img", "vhd", "vhdx"):
                self.finding("MEDIUM", "container", rel, f"disk image container ({typ}/.{ext}) - used to bypass Mark-of-the-Web")
            return self.expand(p, rel, sha)
        return None

    def stream_iocs(self, p, rel, start):
        with open(p, "rb") as f:
            f.seek(max(0, start - 4096))
            while True:
                chunk = f.read(64 << 20)
                if not chunk:
                    break
                self.iocs.scan_bytes(chunk, rel, "raw-stream")
                if len(chunk) < (64 << 20):
                    break
                f.seek(f.tell() - 4096)

    def check_name(self, rel, name, ext, typ):
        if "‮" in name or "‭" in name:
            self.finding("HIGH", "filename", rel, "Right-to-Left override character in filename (extension spoofing)")
        if re.search(r"\.(pdf|docx?|xlsx?|pptx?|jpe?g|png|gif|txt|zip|mp[34])[\s_]*\.(exe|scr|com|pif|bat|cmd|js|jse|vbs|vbe|"
                     r"lnk|hta|ps1|wsf|cpl|msi|iso|img)$", name, re.I):
            self.finding("HIGH", "filename", rel, "double extension masquerading")
        if re.search(r"\s{5,}\.\w+$", name):
            self.finding("MEDIUM", "filename", rel, "many spaces before extension (hides real extension)")
        if ext in EXEC_EXT and typ not in ("zip",) and ext not in ("img", "iso", "vhd", "vhdx", "inf", "url", "lnk"):
            self.finding("MEDIUM" if ext not in ("py", "sh", "txt") else "LOW", "exec-extension", rel,
                         f"executable/script/macro-capable extension .{ext}")
        if ext in DOC_LIKE_EXT and typ in ("pe", "elf", "macho", "lnk", "html", "script-shebang"):
            self.finding("HIGH", "type-mismatch", rel, f".{ext} file is actually {typ}")

    def check_zip(self, p, rel, ext, sha):
        try:
            z = zipfile.ZipFile(p)
            infos = z.infolist()
        except (zipfile.BadZipFile, OSError, ValueError) as e:
            self.finding("LOW", "zip", rel, f"corrupt zip: {e}")
            return None
        names = [i.filename for i in infos]
        enc = any(i.flag_bits & 1 for i in infos)
        total = sum(i.file_size for i in infos)
        is_ooxml = "[Content_Types].xml" in names
        is_odf = "mimetype" in names and any(n == "content.xml" for n in names)
        if enc:
            self.finding("MEDIUM", "archive", rel, "password-protected ZIP (common malware delivery; AV can't see inside)")
        if total > 2 << 30 or (p.stat().st_size and total / max(p.stat().st_size, 1) > 1000):
            self.finding("MEDIUM", "archive", rel, f"zip bomb suspicion: {total:,} bytes uncompressed")
            return None
        for i in infos:
            if i.flag_bits & 1 or i.file_size > 64 << 20:
                continue
            try:
                b = z.read(i)
            except Exception:
                continue
            src = f"{rel}!{i.filename}"
            if is_ooxml and i.filename.endswith(".rels"):
                for m in re.finditer(rb'<Relationship\b[^>]*>', b):
                    tag = m.group(0).decode("utf-8", "replace")
                    if 'TargetMode="External"' in tag:
                        tgt = re.search(r'Target="([^"]+)"', tag)
                        typ_ = re.search(r'Type="[^"]*/([^"/]+)"', tag)
                        t, ty = (tgt.group(1) if tgt else ""), (typ_.group(1) if typ_ else "?")
                        sev = "HIGH" if ty in ("attachedTemplate", "oleObject", "frame", "subDocument") or \
                            t.lower().startswith(("\\\\", "file:", "mhtml:", "ms-msdt:", "search-ms:")) else "INFO"
                        self.finding(sev, "office-external-ref", src, f"external relationship '{ty}' -> "
                                     f"{defang_url(t) if '://' in t else t.replace('.', '[.]')}"
                                     + (" (REMOTE TEMPLATE / OLE INJECTION)" if sev == "HIGH" else ""))
                        if "ms-msdt:" in t.lower() or "!" == t[-1:]:
                            self.finding("CRITICAL", "office-exploit", src, "Follina-style ms-msdt / HTML loader reference")
            if is_ooxml and re.search(rb"(?i)<w:instrText[^>]*>\s*\"?\s*(DDE|DDEAUTO)\b|w:instr=\"\s*(DDE|DDEAUTO)\b", b):
                self.finding("HIGH", "office-dde", src, "DDE field (command execution via Dynamic Data Exchange)")
            if i.filename.lower().endswith("vbaproject.bin"):
                macro_ext = ext in ("docm", "dotm", "xlsm", "xltm", "xlam", "pptm", "potm", "ppam", "sldm")
                self.finding("HIGH" if not macro_ext else "MEDIUM", "office-macro", src,
                             "VBA macro project" + ("" if macro_ext else f" inside non-macro extension .{ext}"))
                self.dump_vba(src, b)
            low = i.filename.lower()
            if low.startswith("xl/macrosheets/"):
                self.finding("HIGH", "office-xlm", src, "Excel 4.0 (XLM) macro sheet")
            if "/embeddings/" in low or low.startswith("word/embeddings"):
                self.finding("MEDIUM", "office-embedded", src, f"embedded object {i.filename}")
                if b[:8] == b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" and (b"Ole10Native" in b or b"O\x00l\x00e\x001\x000\x00N" in b):
                    self.finding("HIGH", "office-embedded", src, "OLE Package (Ole10Native) - embedded file/executable")
            if "/activex/" in low:
                self.finding("MEDIUM", "office-activex", src, "ActiveX control")
            if low.startswith("customui/"):
                if re.search(rb'onLoad="', b):
                    self.finding("LOW", "office-customui", src, "custom ribbon with onLoad callback")
            if low.startswith("xl/externallinks/"):
                self.finding("MEDIUM", "office-external-ref", src, "Excel external workbook link")
            if is_odf and (low.startswith("basic/") or low.startswith("scripts/")):
                self.finding("HIGH", "odf-macro", src, "OpenDocument macro/script")
            if is_odf and re.search(rb"script:event-listener|xlink:href=\"vnd\.sun\.star\.script", b):
                self.finding("HIGH", "odf-macro", src, "OpenDocument event-bound script")
            if is_ooxml or is_odf or not self.a.depth or ext in ("jar", "apk", "xpi", "crx", "vsix", "nupkg", "whl"):
                self.iocs.scan_bytes(b, src, "zip-member")   # plain zips are scanned after expansion instead
            if not is_ooxml and not is_odf:
                if magic_type(b[:0x8010]) in ("pe", "elf", "macho") or i.filename.rsplit(".", 1)[-1].lower() in EXEC_EXT:
                    self.finding("MEDIUM", "archive-content", src, "executable/script inside archive")
        if is_ooxml or is_odf or ext in ("jar", "apk", "xpi", "crx", "vsix", "nupkg", "whl"):
            if ext in ("jar", "apk"):
                self.finding("MEDIUM", "executable", rel, f"{ext.upper()} application package")
            return None
        return self.expand(p, rel, sha) if self.a.depth else None

    def dump_vba(self, src, blob):
        mods = extract_vba(blob)
        d = self.out / "macros"
        d.mkdir(exist_ok=True)
        for name, code in mods:
            fn = d / re.sub(r"[^\w.-]", "_", f"{src}__{name}.vba.txt")[-200:]
            fn.write_text(code)
            hits = sorted({desc for rx, desc in SUSPICIOUS_CODE if rx.search(code)})
            if hits:
                self.finding("HIGH", "macro-code", src, f"VBA module '{name}': " + "; ".join(hits))
            self.iocs.scan_text(code, f"{src}#{name}", "vba-source")
        if not mods:
            self.finding("INFO", "office-macro", src, "VBA present but source not recoverable by built-in parser "
                                                       "(install oletools: olevba)")
        if shutil.which("olevba"):
            tmp = self.out / "macros" / "_tmp.bin"
            tmp.write_bytes(blob)
            r = run(["olevba", "-a", "--decode", str(tmp)])
            (self.out / "macros" / re.sub(r"[^\w.-]", "_", src)[-150:]).with_suffix(".olevba.txt").write_text(r.stdout)
            tmp.unlink()

    def check_ole(self, p, rel, data, ext):
        if b"_\x00V\x00B\x00A\x00_\x00P\x00R\x00O\x00J\x00E\x00C\x00T" in data or b"\x00Attribut" in data:
            self.finding("HIGH", "office-macro", rel, "legacy OLE document with VBA macros")
            self.dump_vba(rel, data)
        if b"O\x00l\x00e\x001\x000\x00N\x00a\x00t\x00i\x00v\x00e" in data:
            self.finding("HIGH", "office-embedded", rel, "embedded OLE Package (Ole10Native)")
        if re.search(rb"(?i)\bDDEAUTO\b|\x13\s*DDE\b", data):
            self.finding("HIGH", "office-dde", rel, "DDE field")
        if shutil.which("olevba"):
            r = run(["olevba", "-a", "--decode", str(p)])
            (self.out / "macros").mkdir(exist_ok=True)
            (self.out / "macros" / (re.sub(r"[^\w.-]", "_", rel)[-150:] + ".olevba.txt")).write_text(r.stdout)

    def check_rtf(self, rel, data):
        low = data.lower()
        for kw, sev, desc in ((b"\\objdata", "HIGH", "embedded OLE object (\\objdata)"),
                              (b"\\objupdate", "HIGH", "\\objupdate - auto-activates embedded object"),
                              (b"\\objautlink", "HIGH", "auto-link object"),
                              (b"0002ce02", "CRITICAL", "Equation Editor CLSID (CVE-2017-11882 family)"),
                              (b"equation.3", "CRITICAL", "Equation.3 object (CVE-2017-11882 family)"),
                              (b"\\*\\template", "MEDIUM", "RTF template reference (remote template injection)"),
                              (b"\\objhtml", "HIGH", "HTML object"), (b"\\objocx", "HIGH", "OCX object"),
                              (b"package", "MEDIUM", "'Package' object (embedded file)")):
            if kw in low:
                self.finding(sev, "rtf", rel, desc)

    def check_pdf(self, p, rel, data):
        def norm(b):
            return re.sub(rb"#([0-9a-fA-F]{2})", lambda m: bytes([int(m.group(1), 16)]), b)
        streams = []
        for m in re.finditer(rb"stream\r?\n", data):
            end = data.find(b"endstream", m.end())
            if end < 0:
                break
            raw = data[m.end():end]
            try:
                streams.append(zlib.decompressobj().decompress(raw, 64 << 20))
            except zlib.error:
                pass
        if any(re.search(rb"/[A-Za-z]*#[0-9a-fA-F]{2}", data[:1 << 22]) for _ in [0]):
            self.finding("MEDIUM", "pdf", rel, "hex-escaped PDF names (#xx) - obfuscation")
        full = norm(data) + b"\n".join(norm(s) for s in streams)
        counts = {k: len(re.findall(re.escape(k) + rb"(?![A-Za-z])", full)) for k in
                  (b"/JavaScript", b"/JS", b"/OpenAction", b"/AA", b"/Launch", b"/EmbeddedFile", b"/URI", b"/SubmitForm",
                   b"/GoToR", b"/GoToE", b"/RichMedia", b"/XFA", b"/AcroForm", b"/ObjStm", b"/Encrypt", b"/ImportData")}
        c = {k.decode(): v for k, v in counts.items() if v}
        if c.get("/JavaScript") or c.get("/JS"):
            self.finding("HIGH", "pdf", rel, f"PDF JavaScript {c}")
        if c.get("/Launch"):
            self.finding("HIGH", "pdf", rel, "PDF /Launch action (runs a program)")
        if c.get("/EmbeddedFile"):
            self.finding("MEDIUM", "pdf", rel, "PDF has embedded file(s)")
        if c.get("/OpenAction") or c.get("/AA"):
            self.finding("MEDIUM" if not (c.get("/JS") or c.get("/JavaScript")) else "HIGH", "pdf", rel,
                         "PDF auto-action on open")
        if c.get("/GoToE") or c.get("/GoToR") or c.get("/SubmitForm") or c.get("/ImportData"):
            self.finding("MEDIUM", "pdf", rel, f"PDF remote/embedded goto or form submit {c}")
        for i, s in enumerate(streams):
            self.iocs.scan_bytes(s, f"{rel}#stream{i}", "pdf-inflated")
            if re.search(rb"(?i)eval\s*\(|unescape\s*\(|String\.fromCharCode", s):
                self.finding("HIGH", "pdf", rel, f"obfuscated JavaScript in stream {i}")
        if shutil.which("pdfid"):
            r = run(["pdfid", "-e", str(p)])
            d = self.out / "pdfid"
            d.mkdir(exist_ok=True)
            (d / (re.sub(r"[^\w.-]", "_", rel)[-150:] + ".txt")).write_text(r.stdout + r.stderr)

    def check_lnk(self, rel, data):
        strs = [m.group(0).decode("utf-16le", "ignore") for m in UTF16_RUN.finditer(data)]
        strs += [m.group(0).decode() for m in re.finditer(rb"[\x20-\x7e]{6,}", data)]
        blob = " ".join(strs)
        hits = sorted({d for rx, d in SUSPICIOUS_CODE if rx.search(blob)})
        target = [s for s in strs if re.search(r"(?i)(cmd|powershell|mshta|wscript|cscript|rundll32|regsvr32|msiexec|"
                                               r"conhost|forfiles|explorer)\.exe", s)]
        sev = "HIGH" if hits or target else "MEDIUM"
        self.finding(sev, "lnk", rel, "Windows shortcut" + (f" launching {target[:3]}" if target else "")
                     + (f"; {'; '.join(hits)}" if hits else "") + "; args: " + blob[:400])

    def check_autorun(self, rel, data):
        txt = data.decode("latin-1")
        acts = re.findall(r"(?im)^\s*(open|shellexecute|shell\\[^=]*|action|icon|label|useautoplay)\s*=\s*(.+)$", txt)
        self.finding("HIGH" if any(a[0].lower() in ("open", "shellexecute") or a[0].lower().startswith("shell")
                                   for a in acts) else "MEDIUM",
                     "autorun", rel, "autorun.inf: " + "; ".join(f"{k}={v.strip()}" for k, v in acts))

    def check_shortcut_file(self, rel, data, ext):
        txt = data.decode("utf-16le", "ignore") if data[:2] in (b"\xff\xfe",) else data.decode("latin-1")
        unc = re.findall(r"(?i)(iconfile|url|iconresource|command|simplelocation|url)\s*=\s*(\\\\[^\r\n]+)", txt)
        unc += [("xml", m) for m in re.findall(r"(?i)<url>\s*(\\\\[^<]+)<", txt)]
        if unc:
            self.finding("HIGH", "ntlm-leak", rel, "UNC path in shortcut/desktop.ini - leaks NTLM hash when the folder is "
                                                   "browsed: " + "; ".join(v.replace(".", "[.]") for _, v in unc))
        m = re.search(r"(?im)^\s*url\s*=\s*(\S+)", txt)
        if m and ext in ("url", "website"):
            u = m.group(1)
            sev = "HIGH" if re.match(r"(?i)(file|search-ms|ms-\w+|javascript|vbscript):", u) else "MEDIUM"
            self.finding(sev, "url-shortcut", rel, "Internet shortcut -> " + (defang_url(u) if "://" in u else u))

    def check_script(self, rel, data, ext, typ):
        text = data[:20 << 20].decode("utf-8", "ignore")
        if data[:2] in (b"\xff\xfe", b"\xfe\xff"):
            text = data.decode("utf-16", "ignore")
        hits = sorted({d for rx, d in SUSPICIOUS_CODE if rx.search(text)})
        if hits:
            sev = "HIGH" if len(hits) >= 2 or ext in ("ps1", "vbs", "js", "hta", "bat", "cmd", "wsf", "sh") else "MEDIUM"
            self.finding(sev, "script", rel, "suspicious code: " + "; ".join(hits))
        if typ in ("html", "svg") and re.search(r"(?i)<script\b", text):
            self.finding("MEDIUM" if typ == "html" else "HIGH", "script", rel, f"{typ.upper()} with embedded <script>"
                         + (" (HTML smuggling pattern: Blob+download)" if re.search(r"(?i)new Blob|msSaveOrOpenBlob|\.download\s*=", text) else ""))
        # decode base64 / PowerShell -enc blobs
        n = 0
        for m in B64_RE.finditer(data[:20 << 20]):
            blob = m.group(0)
            try:
                import base64
                dec = base64.b64decode(blob + b"=" * (-len(blob) % 4), validate=False)
            except Exception:
                continue
            if dec.count(b"\x00") > len(dec) // 3:
                dec_t = dec.decode("utf-16le", "ignore")
            else:
                dec_t = dec.decode("latin-1")
            printable = sum(c.isprintable() or c in "\r\n\t" for c in dec_t[:4000]) / max(len(dec_t[:4000]), 1)
            d = self.out / "decoded"
            d.mkdir(exist_ok=True)
            out = d / (re.sub(r"[^\w.-]", "_", rel)[-150:] + f".b64_{n}.bin")
            out.write_bytes(dec)
            n += 1
            if dec[:2] == b"MZ":
                self.finding("HIGH", "encoded-exe", rel, f"base64 blob decodes to a Windows executable -> {out.name}")
            if printable > 0.85:
                self.iocs.scan_text(dec_t, rel, "base64-decoded")
                hh = sorted({desc for rx, desc in SUSPICIOUS_CODE if rx.search(dec_t)})
                if hh:
                    self.finding("HIGH", "encoded-script", rel, f"decoded base64 contains: {'; '.join(hh)} -> {out.name}")
            if n >= 50:
                break

    def expand(self, p, rel, sha):
        if not shutil.which("7z"):
            return None
        lst = run(["7z", "l", "-slt", "-p-", "-y", str(p)])
        if "Encrypted = +" in lst.stdout or "Wrong password" in lst.stdout + lst.stderr:
            self.finding("MEDIUM", "archive", rel, "password-protected / encrypted archive")
            return None
        sizes = sum(int(x) for x in re.findall(r"(?m)^Size = (\d+)", lst.stdout))
        if sizes > 4 << 30:
            self.finding("MEDIUM", "archive", rel, f"container expands to {sizes:,} bytes - not expanded")
            return None
        dest = self.out / "nested" / sha[:16]
        if dest.exists():
            return None
        dest.mkdir(parents=True)
        r = run(["7z", "x", "-y", "-p-", "-snl-", f"-o{dest}", str(p)], timeout=600)
        if r.returncode not in (0, 1) and not any(dest.iterdir()):
            return None
        return dest

    # --- stage 5
    def av_scans(self):
        targets = [str(d) for d, _ in self.roots] + [str(x) for x in [self.out / "nested",
                                                                      self.out / "decoded"] if x.exists()]
        if shutil.which("clamscan") and not self.a.no_clam:
            self.log("ClamAV scan")
            r = run(["clamscan", "-r", "-i", "--no-summary", "--max-filesize=500M", "--max-scansize=1000M",
                     "--alert-macros=yes", "--alert-encrypted=yes", *targets])
            (self.out / "clamav.txt").write_text(r.stdout + r.stderr)
            for line in r.stdout.splitlines():
                if line.endswith(" FOUND"):
                    path, sig = line.rsplit(": ", 1)
                    self.finding("HIGH", "clamav", path.replace(str(self.out) + "/", ""), sig.replace(" FOUND", ""))
            if "No supported database" in r.stderr or "cl_load" in r.stderr:
                self.log("ClamAV has no signature DB - run: sudo freshclam")
        rules = sorted((Path(self.a.yara_rules)).glob("*.yar*")) if self.a.yara_rules else []
        if shutil.which("yara") and rules:
            self.log("YARA scan")
            res = []
            for t in targets:
                r = run(["yara", "-r", "-w", *map(str, rules), t])
                res.append(r.stdout + r.stderr)
                for line in r.stdout.splitlines():
                    parts = line.split(" ", 1)
                    if len(parts) == 2:
                        self.finding("HIGH", "yara", parts[1].replace(str(self.out) + "/", ""), f"YARA rule {parts[0]}")
            (self.out / "yara.txt").write_text("\n".join(res))
        if shutil.which("bulk_extractor") and not self.a.no_bulk:
            self.log("bulk_extractor over the raw image (incl. unallocated space) - may take a while")
            bed = self.out / "bulk_extractor"
            r = run(["bulk_extractor", "-q", "-o", str(bed), "-x", "all", "-e", "email", "-e", "zip", "-e", "gzip",
                     "-e", "pdf", "-e", "base64", str(self.image)])
            if r.returncode != 0 and not (bed / "url.txt").exists():
                shutil.rmtree(bed, ignore_errors=True)
                r = run(["bulk_extractor", "-q", "-o", str(bed), "-E", "email", str(self.image)])
            (self.out / "bulk_extractor.log").write_text(r.stdout + r.stderr)
            for fn in ("url.txt", "email.txt"):
                f = bed / fn
                if not f.exists():
                    continue
                for line in f.read_text(errors="replace").splitlines():
                    if line.startswith("#"):
                        continue
                    parts = line.split("\t")
                    if len(parts) >= 2:
                        self.iocs.scan_text(parts[1], f"raw-image@{parts[0]}", "bulk_extractor")

    def coverage_gaps(self):
        g = []
        if self.a.no_clam:
            g.append("ClamAV scan disabled (--no-clam)")
        elif not shutil.which("clamscan"):
            g.append("ClamAV NOT installed: no antivirus scan (apt: clamav)")
        elif not any(Path("/var/lib/clamav").glob("*.c[vl]d")):
            g.append("ClamAV has no signature database: scan found nothing by definition (run: sudo freshclam)")
        if not shutil.which("yara"):
            g.append("YARA NOT installed: rules/yara not applied (apt: yara)")
        elif not (self.a.yara_rules and any(Path(self.a.yara_rules).glob("*.yar*"))):
            g.append("no YARA rules found")
        if self.a.no_bulk:
            g.append("bulk_extractor disabled (--no-bulk): unallocated/slack space not carved for URLs")
        elif not shutil.which("bulk_extractor"):
            g.append("bulk_extractor NOT installed: unallocated/slack space not carved for URLs (apt: bulk-extractor)")
        if not shutil.which("7z"):
            g.append("7z NOT installed: nested archives/ISO/VHD not expanded (apt: p7zip-full)")
        if not shutil.which("olevba"):
            g.append("olevba not installed: built-in VBA parser only, no XLM/deobfuscation (pipx install oletools)")
        for t in ("mmls", "tsk_recover", "fls", "icat", "mactime") if self.meta.get("mode") != "mount" else ():
            if not shutil.which(t):
                g.append(f"{t} NOT installed (sleuthkit): file extraction/listing incomplete")
        return g

    # --- report
    def report(self):
        ioc_stats = self.iocs.write(self.out)
        with open(self.out / "file_inventory.csv", "w", newline="") as f:
            w = csv.DictWriter(f, fieldnames=["path", "size", "sha256", "md5", "type", "ext", "mtime_utc", "deleted", "nested_depth"])
            w.writeheader()
            w.writerows(self.inventory)
        self.findings.sort(key=lambda x: (SEV_ORDER.get(x["severity"], 9), x["category"], x["path"]))
        self.meta["finished_utc"] = dt.datetime.now(dt.timezone.utc).isoformat()
        self.meta["coverage_gaps"] = gaps = self.coverage_gaps()
        sev_count = {s: sum(1 for x in self.findings if x["severity"] == s) for s in SEV_ORDER}
        verdict = "MALICIOUS-INDICATORS" if sev_count["CRITICAL"] or sev_count["HIGH"] else \
                  "SUSPICIOUS" if sev_count["MEDIUM"] else "NO-STRONG-INDICATORS"
        res = {**self.meta, "verdict": verdict, "severity_counts": sev_count, "files": len(self.inventory),
               "iocs": ioc_stats, "findings": self.findings}
        (self.out / "image_report.json").write_text(json.dumps(res, indent=2, default=str))
        L = [f"# Image analysis: `{self.image.name}`", "",
             f"- SHA-256 `{self.meta['sha256']}`  MD5 `{self.meta['md5']}`  size {self.meta['size']:,}",
             f"- Hash matches acquisition sidecar: {self.meta.get('sha256_matches_sidecar', 'n/a')}",
             f"- Mode: {self.meta['mode']}   Files analysed: {len(self.inventory)}",
             f"- **Verdict: {verdict}**  {sev_count}", ""]
        if gaps:
            L += ["## Coverage gaps (checks that did NOT run, so a clean verdict is weaker)", ""]
            L += [f"- {g}" for g in gaps] + ["", "Fix with `usbf-doctor` / `bin/check_deps.sh`, then re-run.", ""]
        L += ["## Partitions", ""]
        L += [f"- slot {p['slot']} start {p['start']} len {p['length']} {p['desc']} fs={p['fs']} label={p.get('label')}"
              for p in self.meta["partitions"]]
        L += ["", "## Findings", "", "| Sev | Category | Path | Finding |", "|---|---|---|---|"]
        for x in self.findings:
            L.append(f"| {x['severity']} | {x['category']} | `{x['path'][:120]}` | {x['finding'][:400].replace('|', '/')} |")
        L += ["", "## Network indicators (defanged, never contacted)", "",
              f"{ioc_stats}", "",
              "- `domains_of_interest.txt` - unique defanged domains/IPs after removing XML-namespace and PKI noise",
              "- `domains_defanged.csv`, `urls_defanged.csv` - everything, with category and source file",
              "- `emails_defanged.txt`, `unc_paths_defanged.txt`", ""]
        doi = (self.out / "domains_of_interest.txt").read_text().split()
        L += ["```"] + doi[:200] + ["```"] if doi else ["_none_"]
        L += ["", "## Other outputs", "", "- `file_inventory.csv` (hashes of every file incl. deleted & nested)",
              "- `macros/` extracted VBA source, `decoded/` decoded base64 blobs, `ads/` NTFS streams",
              "- `timeline_p*.csv` MAC timeline, `file_listing_p*.txt` (deleted marked `*`)",
              "- `clamav.txt`, `yara.txt`, `bulk_extractor/`, `pdfid/`", "",
              "_Extracted files are live malware candidates: they have been made non-executable; do not open them "
              "on this host. Hash-lookups (e.g. VirusTotal) leak that you have the sample - follow your OPSEC policy._"]
        (self.out / "image_report.md").write_text("\n".join(L) + "\n")
        print("\n".join(L[:12]))
        print(f"\n[+] report: {self.out / 'image_report.md'}")

    def defuse(self):
        for d in [self.files_dir, self.out / "nested", self.out / "ads", self.out / "decoded"]:
            if not d.exists():
                continue
            for dirpath, dirs, files in os.walk(d):
                for fn in files:
                    fp = os.path.join(dirpath, fn)
                    if not os.path.islink(fp):
                        try:
                            os.chmod(fp, 0o444)
                        except OSError:
                            pass

    def run(self):
        try:
            parts = self.verify_and_partitions()
            if self.a.mount:
                self.mount_image(parts)
            else:
                self.tsk_extract(parts)
            self.log("scanning files")
            self.walk()
            self.av_scans()
        finally:
            self.cleanup()
            self.defuse()
        self.report()


def main():
    from branding import HelpParser
    ap = HelpParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("image", help="raw (dd) image of the device or a partition")
    ap.add_argument("--out", help="output dir (default: <image>_analysis)")
    ap.add_argument("--mount", action="store_true", help="loop-mount read-only instead of userland TSK extraction (root)")
    ap.add_argument("--depth", type=int, default=2, help="nested archive/container depth (0 = don't expand)")
    ap.add_argument("--max-scan-mb", type=int, default=256, help="content-inspect first N MB per file (URLs: whole file)")
    ap.add_argument("--yara-rules", default=str(REPO / "rules" / "yara"), help="dir of .yar files")
    ap.add_argument("--no-clam", action="store_true")
    ap.add_argument("--no-bulk", action="store_true", help="skip bulk_extractor raw-image carve")
    ap.add_argument("--force", action="store_true", help="reuse a non-empty output directory")
    a = ap.parse_args()
    ImageAnalyzer(a).run()


if __name__ == "__main__":
    main()
