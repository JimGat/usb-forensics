# SOP: Analysis of an Unknown / Suspect USB Device

**PinZero Labs** · [pinzerolabs.com](https://pinzerolabs.com)

**Principle:** the suspect device is connected **once**, to a **sacrificial,
quarantined host**, long enough to (1) record what it is and how it behaves and
(2) take a verified read-only image. All further work happens on the image. The
original is bagged as evidence and **never connected to a production system**.

A device can only be shown to be *suspicious*, never proven *safe*. Firmware can
wait for hours, wait for a specific OS or keyboard layout, or wait for a remote
(WiFi/BLE) trigger. Plan around that.

**Time-delayed implants.** O.MG cables, ESP32/RP2040 piggy-back boards and
similar chips can be set to do nothing for minutes, hours or days, to wait for a
date, or to wait for a remote command over their own radio. A quiet observation
window does **not** clear them. The countermeasure is to **not rely on the
device at all**: copy the data off it once (verified image), then move only the
needed files from that image onto a **"Known Clean" device** (Step 4b). The
recipient gets the Known Clean device; the original stays bagged and is never
plugged in again, so a delayed payload never gets a second chance to run.

---

## 1. Threat model: what we are looking for

| Threat | Looks like | How we detect it |
|---|---|---|
| Keystroke injection (Rubber Ducky, Digispark, Pico, Teensy, O.MG) | flash drive, cable, adapter, "gift" | HID/keyboard interface in descriptors; injected keystrokes in capture |
| Composite BadUSB (Bash Bunny, P4wnP1, Pi Zero gadget) | flash drive | HID + storage + network/serial interfaces; Linux-gadget IDs |
| **Mode switch / delayed re-enumeration** | starts as storage, becomes keyboard/NIC later | disconnect + re-enumerate on same port; identity change; descriptor change |
| **Piggy-backed MCU / hidden hub** | normal-looking drive or peripheral | device is a hub; extra devices appear "behind" it after the hub is powered |
| Implant in a cable (O.MG cable, "evil" cables) | charging/data cable | *any* enumeration from a cable; WiFi AP; extra current draw |
| Network hijack (LAN Turtle, PoisonTap) | storage or adapter | ECM/NCM/RNDIS interface |
| Malicious content | ordinary flash drive | macros, LNK, autorun, scripts, executables, exploits, URLs: image analysis |
| Firmware that serves different data per read / per host | ordinary flash drive | two full reads hashed and compared |
| **Host SCSI/storage-stack exploit** (e.g. CVE-2026-98232 "USB2Shell": malformed MODE SENSE → kernel stack OOB → root) | flash drive / USB-SATA enclosure | user-space imaging (kernel stack never binds); every BOT/SCSI response validated; exploit-chain correlation in captures; kernel-version gate |
| Command injection via identity strings (product/serial/INQUIRY/volume label with `$(…)`, backticks, ANSI escapes) | any | string checks in triage, imager, capture and image analysis |
| **Time-delayed / remotely triggered implant** (O.MG, ESP32/RP2040 boards) | anything; quiet during short tests | long `--watch` window; continuous RF/WiFi monitoring for new strong signals; **countermeasure:** data duplication to a Known Clean device, original never reconnected |
| Implant with its own radio (WiFi AP/client, BLE, sub-GHz) | cable, drive, adapter | RF/WiFi detection before, during and after plug-in; new strong emitter that tracks the device |
| USB Killer (capacitor discharge) | flash drive | **electrical**: use a USB isolator + sacrificial hub; nothing in software helps |

---

## 2. Lab setup (one-time)

### Hardware

1. **Sacrificial analysis host**: an old laptop running Linux (Kali or another
   Debian-family distro is the primary platform; Fedora, Arch and openSUSE also work, see
   [Dependencies](DEPENDENCIES.md)), booted from a known-good image, **no network** (WiFi off, cable out), on battery. Re-image it
   after any HIGH/CRITICAL result.
2. **Galvanic USB isolator** (ADuM4160/ADuM3160-based, full-speed) *or* at least a
   cheap powered hub you're willing to lose, between host and suspect. This protects
   against USB-Killer-class devices. Note: most isolators are limited to 12 Mb/s, so
   remove the isolator for the imaging step once the device is known to be
   electrically benign.
3. **Dedicated USB port/bus** for the suspect. Run `lsusb -t` and pick a port
   that sits on a bus with *no* other devices (often a rear port or a USB-C port on
   another controller). Then use `--bus N` so the capture never contains your
   own keystrokes.
4. **USB power meter (inline)**, about $15. A plain flash drive idles at roughly 20–60 mA.
   A drive or cable that idles at 80–250 mA, or has periodic spikes, has a radio (ESP32/WiFi) or MCU inside.
5. **Power-only source**: a USB charger or power bank (no data lines) plus a
   "USB condom"/data-blocker. Use it for the RF test below.
6. Optional, gold standard: a **hardware USB protocol analyzer** inline
   (Great Scott Gadgets Cynthion, Total Phase Beagle 480, Ellisys). It sees bus
   traffic *below* the OS, including anything before or outside enumeration, and
   can't be tampered with by the host.
7. **RF / WiFi detection kit** (required for cables and any device you can't
   open). Implants like O.MG cables and ESP32 boards carry their own radio and
   can be controlled or exfiltrate data over the air, bypassing USB entirely.
   - A **WiFi adapter that supports monitor mode** (2.4 + 5 GHz) with
     `airodump-ng`/Kismet, and a **BLE scanner** (laptop `bluetoothctl`,
     `btmon`, or a phone with nRF Connect).
   - A **hand-held RF detector / spectrum analyzer** (e.g. tinySA, RF Explorer,
     or an SDR such as HackRF/RTL-SDR) to catch emitters that aren't WiFi or BLE
     (sub-GHz 315/433/868/915 MHz, proprietary 2.4 GHz) and to localize a signal.
   - Ideally an **RF-shielded box or Faraday bag** with the USB cable passed
     through a filtered feed-through. If a signal vanishes when the device is
     inside and the box is closed, it came from the device.
8. **Known Clean media** for data hand-back (Step 4b): new, sealed USB drives
   (or write-once optical media) from a trusted supply chain, wiped and
   formatted on a trusted host before use. Keep a stock in the lab.
9. Optional: a **hardware USB write blocker** (e.g. Tableau T8u, CRU USB
   WriteBlocker). These only pass the mass-storage protocol, which makes them a
   good HID firewall for the imaging step.

### Software

```bash
git clone https://github.com/JimGat/usb-forensics usb-forensics && sudo bash usb-forensics/install.sh
usbf-doctor                      # verify all dependencies + host capabilities
usbf-selftest                    # offline self-test, no hardware needed
```

Every dependency, what it's for and its package name per distribution are listed in
[Dependencies](DEPENDENCIES.md).

`usbf-doctor` must report **"All required dependencies satisfied"**, and the
self-test must not report SKIPPED sections, before you use the host on a real
case. Re-run `usbf-doctor` before each case: it also checks that ClamAV
signatures are under 14 days old. Missing recommended tools don't stop the
analysis, but they reduce coverage, and `image_report.md` lists them under
"Coverage gaps".

Keep the analysis host's kernel patched. The installer and every triage run
print the running kernel's status against `data/kernel_vulns.json`.

**First live run (recommended):** rehearse the full procedure with a known-good
flash drive, then with a deliberately "hostile" test device if you have one
(e.g. a Pi Zero/RP2040 running a test gadget).

---

## 3. Procedure

### Step 0: Intake & documentation (before ANY power)

- Assign a case ID; start chain-of-custody form (who, when, where found, how bagged).
- Photograph all sides with a scale. Record markings, logos, serial numbers, weight
  (compare with a known-good unit of the same model: implants add mass).
- **Physical inspection**: seams, glue, tool marks, mismatched plastics, a
  "too-heavy" or "too-long" USB-A shell, visible PCB through translucent shells.
  If permitted, open the case. O.MG cables hide the implant inside the USB-A
  shell; an X-ray or a strong flashlight against the shell may show the PCB.
- Decide what the device **claims** to be (`--claimed storage|cable|keyboard|…`).
  The tool scores mismatches between the claim and what the device enumerates as.

### Step 1: Power-only checks (no data connection)

1. Plug the suspect into the **power meter → power-only charger**. Record idle
   current for 2–5 minutes.
2. **RF / WiFi survey: look for new, strong signals that pop up.** O.MG cables
   and many ESP32-based implants create a WiFi access point, join a WiFi network
   as a client, or advertise over BLE. Hidden SSIDs and randomized MACs are
   common, so look at **signal strength and timing**, not names.
   1. **Baseline (device unpowered), 5–10 minutes**, at the exact bench position:
      ```bash
      sudo airmon-ng start wlan0
      sudo airodump-ng --band abg -w rf_baseline --output-format csv wlan0mon
      sudo btmon -w ble_baseline.btsnoop &  bluetoothctl scan on
      ```
      Also sweep with the hand-held RF detector / spectrum analyzer (2.4 GHz,
      5 GHz, sub-GHz) and record the noise floor.
   2. **Power the device** (power-only source) **with the antenna about 30 cm away**
      and keep logging under a new name (`-w rf_powered`). Watch for:
      - a **new AP, client (probe requests) or BLE advertiser** that wasn't in
        the baseline, including hidden SSIDs and random MACs;
      - a **strong signal** (roughly −20 to −45 dBm at 30 cm), which means it is
        on the bench, not next door;
      - a signal that **tracks the device**: it gets stronger when the antenna
        or hand-held detector moves closer, appears or disappears when the device
        is powered or unpowered, or vanishes in the shielded box;
      - **bursts on the spectrum analyzer** outside WiFi/BLE (sub-GHz or
        proprietary 2.4 GHz).
   3. **Keep monitoring**, because a delayed implant may bring its radio up
      later. Leave the capture running for the whole power-only check (at least
      15 minutes, longer for high-risk cases) and again during Step 3.
   4. Diff the CSVs (`rf_baseline-01.csv` vs `rf_powered-01.csv`) and attach
      both, plus photos of the RF detector readings, to the case.

   Any new emitter that appears with the device, or any strong signal localized
   to it, is **CRITICAL**: the device contains a radio. Proceed only with the
   device in a shielded box, if available, and plan on the Known Clean hand-back.
3. A **cable** that draws measurable current with nothing attached at the other
   end has electronics in it.

### Step 2: Quarantine the analysis host

```bash
sudo bin/usb_lockdown.sh enable
sudo bin/usb_lockdown.sh status
```

This sets `authorized_default=0` and `interface_authorized_default=0` on every
USB bus, so a new device is enumerated (descriptors read) but **not configured and
no driver binds**. No keyboard, network, serial or storage driver will touch it.
It also stops udisks2 (no automount), adds a udev rule that forces any USB block
device read-only, and loads `usbmon`. Already-connected devices (your keyboard)
keep working. Better still, work over a local console only.

### Step 3: Live triage + capture + imaging

```bash
lsusb -t                       # choose the empty bus, e.g. bus 3
sudo python3 bin/usb_triage.py --case CASE-2026-001 --examiner "J. Doe" \
     --claimed storage --bus 3 --image \
     --pre-watch 120 --watch 900 --post-watch 120 \
     --notes "found in lobby, evidence bag #1234"
```

What happens:

| Phase | Device state | Watch for |
|---|---|---|
| A (`--pre-watch`) | enumerated, **unauthorized** | descriptors, risk score, re-enumeration |
| B (`--watch`) | **configured** (SET_CONFIGURATION sent), interfaces blocked; suspect hub interfaces enabled so hidden downstream devices appear (and stay unauthorized) | delayed mode switches, hidden hubs/MCUs, new interfaces |
| C (`--image`) | only the class-0x08 storage interface authorized. Default `--imaging-mode userspace`: kernel `usb-storage`/`uas` are blocked (IGNORE_DEVICE quirk + autoprobe off), and a privilege-dropped user-space process speaks Bulk-Only/SCSI and validates every response | image per LUN + SHA-256/MD5, image re-hash, **second full device read** compared, storage-protocol anomalies (incl. USB2Shell pattern) |
| end | de-authorized, you unplug | |

Many implants only start after SET_CONFIGURATION, so that is when Phase B begins.
For **time-delayed** devices, make `--watch` long (`--watch 3600` or more) and leave
it on the isolated port. Every event is timestamped in `triage.log` and
`udev_monitor.log`.

**Keep the RF / WiFi monitors from Step 1 running for the whole triage**
(a second machine or a phone works if the analysis host must stay radio-silent).
Some implants only switch on their radio once they have USB data lines or
after a timer. Note the clock time of any new strong signal so it can be
lined up with the USB timeline in `triage.log`. A radio that comes up
mid-triage is CRITICAL even if the USB side looks clean.

Even a long watch window can't prove a device has no delayed payload. That
is why the data is duplicated and handed back on a **Known Clean device**
(Step 4b), and why the original is never reconnected.

**Imaging modes.** `userspace` (default) never lets the host kernel parse the
device's SCSI data, so host storage-stack bugs such as **CVE-2026-98232
(USB2Shell)** are not reachable. If the device is UAS-only (no Bulk-Only
alternate setting), use `--imaging-mode vm`. The storage interface is then
left unbound so you can pass it to a disposable VM (the tool prints the QEMU /
virt-manager settings), and the host capture still records the traffic.
`--imaging-mode kernel` (classic usb-storage + `/dev/sdX`) is refused on
kernels listed as vulnerable in `data/kernel_vulns.json`.

**If Phase A shows HIGH/CRITICAL (keyboard, network, hub, gadget IDs)**, it is
still safe to proceed to imaging: only the storage interface is ever enabled. If
there is no storage interface, there is nothing to image. Go to Step 5 if you
need to see the payload.

Outputs in `cases/CASE-…/`:

- `triage_report.md/.json`: verdict, capabilities, descriptors, timeline, hashes
- `evidence/*.dd` + `.sha256/.md5`: the image
- `evidence/usb_capture.pcapng`: usbmon capture (+ `_suspect_only` if all-bus)
- `pcap_analysis/`: enumeration timeline, SCSI commands, mode-switch detection
- `udev_monitor.log`, `triage.log`, `dumpcap.log`

After triage: `sudo bin/usb_lockdown.sh disable` (or leave it on: it's an analysis box).

Bag the device. **Do not reconnect it.**

### Step 4: Image analysis (offline, any machine)

```bash
python3 bin/analyze_image.py cases/CASE-2026-001/evidence/CASE-2026-001_sdb.dd
# or, to inspect via a real read-only mount (root):
sudo python3 bin/analyze_image.py IMAGE.dd --mount
```

Default mode extracts files with The Sleuth Kit in user space, which is safer
than mounting. A crafted filesystem is a known kernel attack surface; TSK
also recovers **deleted** files. `--mount` loop-mounts with
`ro,noexec,nosuid,nodev,norecovery` on a read-only loop device.

Key outputs in `<image>_analysis/`:

| File | Content |
|---|---|
| `image_report.md` | verdict + every finding sorted by severity |
| `domains_of_interest.txt` | **sanitized `[.]` domain list** (noise like XML namespaces and PKI removed) |
| `urls_defanged.csv`, `domains_defanged.csv` | all URLs/domains with category, count, source file, extraction method |
| `emails_defanged.txt`, `unc_paths_defanged.txt` | other network indicators |
| `macros/` | recovered VBA source (+ olevba output if installed) |
| `decoded/` | decoded base64 / PowerShell `-enc` blobs |
| `file_inventory.csv` | SHA-256/MD5/type of every file incl. deleted and nested |
| `timeline_p*.csv` | MAC timeline; `file_listing_p*.txt` (deleted = `*`) |
| `clamav.txt`, `yara.txt`, `bulk_extractor/` | scanner output |

**NTFS alternate data streams (ADS).** NTFS lets any file or folder carry extra,
named content streams (`invoice.txt:payload.exe`). Explorer, `dir` and file sizes
don't show them, and they survive copies between NTFS volumes, so attackers use them
to hide executables, scripts, configuration or exfiltrated data behind harmless-looking
files. The analyzer lists every stream with The Sleuth Kit (including streams on
**deleted** files) and extracts each one to `ads/`. Each stream then gets the **same
full analysis as a regular file**: type detection, executable and script checks,
macros, ClamAV/YARA and URL extraction. On top of that:

| Stream | Rating |
|---|---|
| Executable (PE/ELF/Mach-O) inside a stream | **HIGH** |
| Archive, Office, PDF, RTF, LNK or HTML content inside a stream | **HIGH** |
| Any other non-standard stream | MEDIUM (inspect `ads/<file>`) |
| `Zone.Identifier` (Mark-of-the-Web) | Parsed for provenance: zone (Internet, etc.) plus defanged `HostUrl`/`ReferrerUrl` |
| Common Windows/app streams (`SmartScreen`, `com.dropbox.attributes`, `AFP_AfpInfo`, ...) | INFO |
| Stream larger than 512 MB | Flagged; only the first 512 MB is extracted |

Notes: FAT32 and exFAT, the usual flash-drive formats, have no ADS. A drive
formatted NTFS deserves a closer look. Copying files off the image with a normal
copy to FAT or exFAT media silently **drops** streams, which is one more reason to
work from the image and hand back data on a Known Clean device (Step 4b). A
missing `Zone.Identifier` on a file that clearly came from the Internet can mean the
Mark-of-the-Web was deliberately stripped.

URLs are found in: every file (ASCII and UTF-16), zip/OOXML/ODF members,
inflated PDF streams, recovered VBA, decoded base64, NTFS streams, and,
via bulk_extractor, **unallocated/slack space of the raw image**. URLs are
**never resolved or fetched**. If you enrich them (VirusTotal, URLScan, passive
DNS), remember lookups can tip off the adversary; follow your OPSEC policy.

### Step 4b: Data duplication to a Known Clean device (hand-back)

When the owner or the investigation needs the data from the suspect device,
**give them a copy on a Known Clean device. Never return or reuse the
original.** This is the countermeasure for time-delayed and remotely triggered
implants (O.MG cables, piggy-back MCUs, firmware that waits for a date or
host). A delayed payload lives in the device's hardware/firmware, so it can't
follow plain file data onto new media.

1. Start from the **verified image** (SHA-256 matches, second read
   matched), not from the device.
2. Choose what to transfer: only the files the recipient needs. Leave out
   anything the analysis flagged (macros, LNK, scripts, executables,
   autorun/desktop.ini, HIGH/CRITICAL files), or hand those over only as
   password-protected archives clearly marked as malicious samples.
   If you can, convert documents to inert formats (PDF/A, plain text, images).
3. Prepare the **Known Clean device**: new, sealed media from a trusted source.
   On a trusted host, wipe it (`blkdiscard` or a full `dd if=/dev/zero`),
   create a fresh filesystem, and label it with the case ID.
4. Copy the selected files from the extracted image directory
   (`<image>_analysis/extracted/…`) to the Known Clean device. Do this on a
   trusted workstation that received the extracted files over the network or
   through a second clean device, **not** with the suspect plugged in anywhere.
5. Write a manifest and verify it on the Known Clean device:
   ```bash
   (cd /media/KNOWN_CLEAN && find . -type f ! -name MANIFEST.sha256 -exec sha256sum {} + > MANIFEST.sha256)
   (cd /media/KNOWN_CLEAN && sha256sum -c MANIFEST.sha256)
   ```
   Cross-check the hashes against `file_inventory.csv` so every file maps back
   to the evidence image.
6. Record in chain of custody: which files were transferred, which were
   withheld and why, the Known Clean device's serial, who received it, and when.
7. Bag and seal the original. It stays evidence and is never plugged in again,
   including "just to check something".

### Step 5 (optional): Detonation in a sacrificial VM to see the payload

When the device is a keyboard/HID and you need to know what it types:

1. On the sacrificial host, start a throwaway VM (Windows target if the
   payload is likely Windows-focused) **with no network**, snapshot it.
2. Start capturing on the host: `sudo dumpcap -i usbmon3 -w payload.pcapng`.
3. Pass the device through to the VM (virt-manager → Add Hardware → USB Host
   Device, or QEMU `-device usb-host,vendorid=0x….,productid=0x….`). The VM's
   HID driver polls the device, so the keystrokes flow through the host's usbmon
   but land in the VM.
4. Wait as long as needed (time-delayed payloads), then analyze:
   ```bash
   python3 bin/usb_pcap_analyze.py payload.pcapng --bus 3
   ```
   You get the decoded keystroke text (`decoded_keystrokes.txt`), typing-speed
   and timing-regularity analysis, hotkeys (Win+R, Ctrl+Alt+T, Alt+F2, UAC Alt+Y),
   the delay between configuration and first keystroke, lock-key/LED games (OS
   fingerprinting, keystroke-reflection exfiltration), and defanged URLs typed.
5. Revert the VM; re-image the host if anything executed.

### Step 6: Reporting

Combine `triage_report.md`, `pcap_analysis/pcap_report.md`, `image_report.md`,
photos, power measurements, RF/WiFi baseline and monitoring logs, the Known Clean
hand-back manifest, and chain-of-custody. Record all SHA-256 values
(they are in the JSON reports).

---

## 4. Interpreting results

| Indicator | Meaning |
|---|---|
| Boot keyboard on a "flash drive" or "cable" | Keystroke injector. Treat as hostile. |
| HID + Mass Storage composite | Classic BadUSB layout (some legit security keys/KVMs too: check model) |
| ECM/NCM/RNDIS NIC on storage | Network hijack implant |
| Device class 09 (hub) on a single-function device | Hidden hub, likely a piggy-backed MCU |
| Re-enumeration / identity change on same port | Mode switch (malicious, or a 3G-modem style "ZeroCD" that also does this) |
| `START STOP UNIT` eject / vendor SCSI opcodes | usb_modeswitch-style trigger or vendor tooling |
| INQUIRY says CD-ROM | Virtual CD (U3/ZeroCD/autorun installer) |
| Executable or script hidden in an NTFS alternate data stream | Deliberate hiding. Treat as malicious, and check the host file and the Zone.Identifier provenance |
| Second-read hash mismatch without bad sectors | Firmware serving different content (or dying flash) |
| Linux Foundation 1d6b:0104, "Gadget" strings | Pi Zero / P4wnP1 style Linux gadget |
| "USB2Shell exploit chain observed" (CRITICAL) | Device is attacking the Linux SCSI scan (CVE-2026-98232). If the host was unpatched and the kernel stack touched it: **treat the host as compromised**, re-image it. Capture files may contain leaked kernel memory. |
| MODE SENSE / INQUIRY / sense length inconsistencies, CSW residue > requested, block size 0, babble | Firmware fuzzing or exploiting host storage parsers |
| CDL advertised / vendor `ATA` on a "flash drive" | USB-SATA bridge (legit for SSD enclosures) or USB2Shell precondition |
| `$(…)`, backticks, `;`, `|`, ANSI escapes in USB/INQUIRY strings or volume label | Command-injection / log-injection payload aimed at udev rules, automounters, inventory/EDR scripts |
| New strong WiFi AP/client, BLE advertiser or other RF emitter that appears with the device | The device contains a radio (O.MG-style cable, ESP32 implant). CRITICAL even if USB looks clean. |
| RF emitter that appears only after a delay | Timed or remotely triggered implant. Assume it has a delayed payload; hand data back only on a Known Clean device. |
| Dev-board VID (Arduino, Teensy, RP2040, ESP32, Digispark) | Programmable HID: almost never legit in a "flash drive" |

A clean result means *no indicators were observed during the observation
window*. It does **not** mean the device is safe.

## 5. Known limitations

- Software capture (usbmon) shows what the host stack sees. It cannot see
  electrical-level tricks, out-of-spec signalling, or traffic the host
  controller drops. Use a hardware analyzer for that.
- Malicious firmware can fingerprint the host (Linux vs Windows, descriptor
  request order) and stay dormant on Linux. Step 5 with a Windows VM helps.
- Imaging captures what the controller *presents*. Hidden flash areas,
  firmware, and fake-capacity tricks are not visible without chip-off analysis.
- **Time-delayed payloads**: no observation window is long enough to rule
  them out. The control is procedural: one-time imaging, Known Clean hand-back,
  original never reconnected.
- RF detection only finds radios that transmit while you watch. An implant that
  only listens (or transmits rarely) can stay silent; shielding during
  triage and the Known Clean hand-back cover that gap.
- VID/PID lists are leads only: implants spoof legitimate IDs.
- Keystroke decoding assumes a US layout and boot-protocol reports.
- Protocol detection relies on known patterns and generic sanity checks. A novel
  host-stack exploit may use responses that look valid. The protection against
  unknown bugs is architectural (user-space imaging, sacrificial host), not
  signature-based.
- Descriptor parsing at enumeration (Phase A) still happens in the host kernel.
  Bugs in the core USB enumeration code can't be avoided in software; only a
  sacrificial host or a hardware gatekeeper helps.
