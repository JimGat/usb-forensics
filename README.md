# usb-forensics

![PinZero Labs P-trace logo](docs/assets/pinzero-p-trace-logo.png)

**A PinZero Labs project** · [pinzerolabs.com](https://pinzerolabs.com)

Toolkit and SOP for safely analyzing **unknown / suspect USB devices** on a sacrificial
Linux analysis host (Debian-family primary; Fedora, Arch and openSUSE also supported, see
[Dependencies](docs/DEPENDENCIES.md)):

- **Identify** what a device really is (descriptors, interfaces, IDs) *without*
  letting any driver bind to it.
- **Detect** BadUSB behaviour: keystroke injection, hidden hubs / piggy-backed
  microcontrollers, network-adapter implants, O.MG-style cables, delayed
  **mode switching / re-enumeration**.
- **Capture** all USB traffic (usbmon) and analyze it: enumeration timeline,
  identity changes, SCSI commands (eject/vendor), decoded injected keystrokes,
  LED-based fingerprinting/exfiltration.
- **Image** storage once, read-only, with hash verification and a second-read
  consistency check. After that, **never plug the device in again**.
- **Analyze the image** offline: deleted files, macros (VBA source recovered),
  remote-template/DDE/OLE tricks, PDF JavaScript, LNK/autorun/desktop.ini
  traps, scripts and encoded PowerShell, executables, **NTFS alternate data
  streams** (hidden payloads, Mark-of-the-Web provenance), ClamAV/YARA, and a
  **defanged list of every URL/domain** (`evil[.]com`) found in files, archives,
  documents and unallocated space.

> **Documentation:** the full procedure (hardware setup, RF/WiFi survey, O.MG cable
> checks, imaging, Known Clean hand-back, payload detonation in a VM) is in the
> **[project wiki](https://github.com/JimGat/usb-forensics/wiki/Standard-Operating-Procedure)**
> (also in the repo: [docs/SOP.md](docs/SOP.md)).

## Install (one line)

```bash
git clone https://github.com/JimGat/usb-forensics usb-forensics && sudo bash usb-forensics/install.sh
```

or straight from GitHub (pin a release tag you have reviewed; piping a script into a
root shell trusts whoever controls that URL):

```bash
curl -fsSL https://raw.githubusercontent.com/JimGat/usb-forensics/v1.0.0/install.sh | sudo bash -s -- --ref v1.0.0
```

The installer installs dependencies with the system package manager (apt, dnf, pacman
or zypper; the list is in [docs/DEPENDENCIES.md](docs/DEPENDENCIES.md)), deploys to `/opt/usb-forensics`, adds
`usbf-*` commands to `/usr/local/bin`, reports whether the running kernel is
vulnerable to known USB-reachable bugs, and runs the offline self-test.
After installing packages it **verifies** every dependency and host capability
(`bin/check_deps.sh`, also installed as `usbf-doctor`) and stops if anything
required is missing. Missing *recommended* tools (ClamAV, YARA, bulk_extractor,
7z, oletools, mtools) are listed as reduced coverage, and `analyze_image.py`
prints any skipped scanner under "Coverage gaps" in its report.
Options: `--no-deps --no-test --no-host-checks --force --lockdown --prefix --bindir --ref --uninstall [--purge]`.

The installer is built to fail safe and can be re-run at any time (upgrade = run it again):

- **Works however it's started:** via `sh` or `bash`, with or without the executable
  bit, from a checkout or piped from curl.
- **Logs every run** to `/var/log/usb-forensics/`.
- **Package managers:** apt waits for the dpkg lock and repairs an interrupted dpkg run;
  pacman waits for its lock and does a full sync+upgrade, as Arch requires. Index
  refreshes and failed packages are retried, and alternatives are tried in order
  (e.g. `7zip`, then `p7zip`).
- **Validates before deploying:** files are staged and checked (shell/Python syntax,
  JSON, required files) and a `MANIFEST.sha256` is written. Only then is the new
  version swapped in atomically, so a failed upgrade leaves the previous install
  working.
- **Never touches evidence:** `cases/` is moved across, never copied or deleted.
- **Fixed permissions and PATH:** modes and ownership are set no matter what the
  checkout had. Wrappers set their own PATH, and commands are linked where `sudo`
  can find them if its `secure_path` lacks `/usr/local/bin`.
- **Refuses to do damage:** a system directory as `--prefix`, a prefix inside the
  source, overwriting files it didn't create, or `--uninstall` on a directory that
  isn't a usb-forensics install.
- **Self-test as you:** runs as the invoking (non-root) user.
- **Behind a proxy**, use `sudo -E bash usb-forensics/install.sh` so the proxy
  settings survive sudo.

## Quick start

```bash
sudo usbf-lockdown enable                      # quarantine new USB devices
lsusb -t                                       # pick an empty bus for the suspect
sudo usbf-triage --case CASE-001 --claimed storage --bus 3 --image --watch 900
# plug in when prompted ... unplug when told

usbf-image /opt/usb-forensics/cases/CASE-001/evidence/CASE-001_3-4_lun0.dd
cat /opt/usb-forensics/cases/CASE-001/evidence/*_analysis/domains_of_interest.txt
usbf-selftest                                  # offline self-test (no hardware)
usbf-doctor                                    # dependency / host readiness check
```

## Documentation

| | |
|---|---|
| [Wiki home](https://github.com/JimGat/usb-forensics/wiki) | Overview, install, quick start |
| [Standard Operating Procedure (wiki)](https://github.com/JimGat/usb-forensics/wiki/Standard-Operating-Procedure) | Full step-by-step procedure, with section navigation |
| [docs/SOP.md](docs/SOP.md) | The same procedure in the repo (source of truth). The wiki is regenerated from the repo automatically on every push to `main` |
| [Dependencies (wiki)](https://github.com/JimGat/usb-forensics/wiki/Dependencies) / [docs/DEPENDENCIES.md](docs/DEPENDENCIES.md) | Every dependency, what it's for, and its package name on Debian/Kali/Ubuntu, Fedora, Arch and openSUSE. Generated from [`data/dependencies.json`](data/dependencies.json), the same file the installer and `usbf-doctor` read |
| [AGENTS.md](AGENTS.md) | Rules for AI agents and contributors: sources of truth, the auto-generated wiki (branding goes in the generator, not the wiki), tests, and safety |
| [docs/CARDPUTERZERO_HANDOFF.md](docs/CARDPUTERZERO_HANDOFF.md) | Design handoff for the planned M5Stack CardputerZero handheld app: decisions, integration contract, hardware constraints, safety invariants |

## Tools

| Script | Purpose | Root |
|---|---|---|
| `bin/usb_lockdown.sh enable\|disable\|status` | Quarantine: new USB devices/interfaces unauthorized, no automount, USB block devices forced read-only, usbmon loaded | yes |
| `bin/usb_triage.py` | Guided live triage: capture → enumerate unauthorized → configure with interfaces blocked → image storage-only → report | yes |
| `bin/usb_bot_imager.py` | User-space Bulk-Only/SCSI imager (kernel storage stack never binds; validates every response; drops to `nobody`) | yes |
| `bin/usb_pcap_analyze.py` | Analyze any usbmon pcap/pcapng (mode switch, keystrokes, SCSI command/response validation, USB2Shell chain, LEDs) | no |
| `bin/check_deps.sh [--strict]` | Dependency + host-capability check (`usbf-doctor`): required / recommended / optional, ClamAV DB age, YARA rules compile, usbmon, USB authorization, kernel CVE status | no |
| `bin/scsi_checks.py` | Shared BOT/SCSI response validators, identity-string injection checks, host-kernel CVE lookup | |
| `bin/analyze_image.py` | Offline image analysis + defanged URL/domain extraction | no (`--mount` needs root) |
| `data/suspicious_usb_ids.json` | VID/PID + string intel (extend it) | |
| `data/kernel_vulns.json` | USB-reachable host-kernel CVEs + fixed versions (extend it) | |
| `rules/yara/*.yar` | YARA rules run against extracted files (drop in more) | |

## How the "safe enumeration" works

Linux USB authorization (`/sys/bus/usb/devices/usbN/authorized_default=0` and
`interface_authorized_default=0`) lets the kernel read a new device's
descriptors while **refusing to configure it or bind any driver**. The triage
tool then escalates step by step:

1. unauthorized: descriptors only
2. device authorized: SET_CONFIGURATION, which many implants wait for, but
   every interface stays unbound (HID keystrokes go nowhere)
3. only the Mass-Storage interface authorized, for imaging. **By default it is
   never handed to the kernel**: `usb-storage`/`uas` are told to ignore the
   device, and `usb_bot_imager.py` speaks Bulk-Only Transport + SCSI itself
   through usbfs, validating every response before using any length field.

A hidden hub's interface is enabled in step 2 so downstream implants show up,
but those devices themselves stay unauthorized.

## Imaging modes and storage-protocol exploits (e.g. USB2Shell, CVE-2026-98232)

Malicious storage firmware can attack the **host's** SCSI/USB-storage code just
by being scanned. Example: **CVE-2026-98232 "USB2Shell"**. A device that says it
is an ATA device and advertises Command Duration Limits answers MODE SENSE(10)
for page 0x0A/0xF2 with a length shorter than its own header. The
`scsi_cdl_enable()` length math wraps: an out-of-bounds stack write, and a
MODE SELECT that leaks 64 bytes of kernel stack to the device. Root was
demonstrated. It affects Linux 6.5+ and is fixed in 6.6.158, 6.12.112, 6.18.54, 7.2.8 and 7.3.

| `--imaging-mode` | Host kernel parses device's SCSI data? | Use |
|---|---|---|
| `userspace` (default) | **No**: privilege-dropped user-space parser | normal case; immune to host SCSI-stack bugs |
| `vm` | No (VM kernel does) | UAS-only devices, or to image with standard tools in a disposable VM |
| `kernel` | **Yes** | legacy; **refused** if the running kernel is in `data/kernel_vulns.json` as vulnerable (override `--force-kernel-imaging`) |

Detection, both live and in any capture: INQUIRY vendor `ATA`, CDL advertised
in REPORT SUPPORTED OPERATION CODES, short MODE SENSE(10) on page 0x0A/0xF2,
and MODE SELECT from the host are correlated into a CRITICAL "USB2Shell exploit
chain" finding. More generally, CSW signature/tag/residue/status, over-long
replies, babble, inconsistent INQUIRY/MODE SENSE/sense/READ CAPACITY lengths,
block size 0, out-of-range GET MAX LUN, unsolicited data, and **shell/ANSI/format-string
payloads in USB strings, INQUIRY fields and volume labels** are all flagged.

## Safety notes

- Use a **sacrificial, offline** host and a USB isolator or a hub you can lose (USB Killer).
- The default capture interface (`usbmon0`) records **all** buses, including
  your own keyboard. Use `--bus N` with the suspect on a dedicated bus.
- Extracted files are real malware candidates. They are made non-executable;
  don't open them on the analysis host.
- URLs are only extracted and defanged, **never** visited or resolved.
- **RF / WiFi detection:** O.MG cables and ESP32-type implants carry their own
  radio. Baseline the room with a monitor-mode WiFi adapter, a BLE scanner, and a
  hand-held RF detector / spectrum analyzer. Then watch for **new strong signals
  that pop up** when the device is powered, and keep watching through triage
  (radios may come up late). See SOP Step 1.
- **Time-delayed implants:** O.MG cables and other chips can wait minutes, days, or
  for a remote trigger before acting, so no observation window proves a device is
  safe. Countermeasure: **duplicate the data once** (verified image), move only the
  needed files onto a **Known Clean device** for the recipient, and never plug the
  original in again. See SOP Step 4b.
- No result proves a device is safe (time-delayed/host-fingerprinting firmware).

## Repo hygiene

`cases/`, images, and captures are git-ignored. **Never commit evidence.**

## License

Copyright 2026 JimGat. Licensed under the [Apache License, Version 2.0](LICENSE).

PinZero Labs names, marks and artwork retain their separate owner-controlled status; see [artwork provenance and rights](docs/assets/README.md) and [terminal branding behavior](docs/BRANDING.md).

This toolkit calls third-party tools (tshark/dumpcap, The Sleuth Kit, ClamAV, YARA,
bulk_extractor, oletools, ...) as separate programs; they keep their own licenses
and are installed from your distribution, not bundled here.

## Disclaimer

Provided "as is" (see LICENSE). No tool can prove a USB device is safe. Follow your
organization's evidence-handling and legal procedures, and use a sacrificial,
isolated host.
