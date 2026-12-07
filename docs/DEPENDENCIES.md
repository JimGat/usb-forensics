# Dependencies

> **Generated file - do not edit.** Source of truth: [`data/dependencies.json`](../data/dependencies.json), which the installer (`install_deps.sh`) and the dependency check (`usbf-doctor`) also read. Regenerate with `python3 tools/gen_deps_doc.py`.

Check any host at any time with:

```bash
usbf-doctor            # or: bash bin/check_deps.sh
```

## Supported platforms

The analysis host is expected to be a **sacrificial Linux machine**. The tools are portable Python plus standard Linux kernel features. Only the package names differ between distributions.

| Package manager | Distributions | Status |
|---|---|---|
| `apt` | Debian 12+, Kali, Ubuntu 22.04+, Raspberry Pi OS | primary - tested on real hardware (Kali) and in CI |
| `dnf` | Fedora | secondary - tested in CI containers only |
| `pacman` | Arch Linux | secondary - tested in CI containers only |
| `zypper` | openSUSE Tumbleweed | secondary - tested in CI containers only |

Other distributions: install the equivalent packages by hand, then run `usbf-doctor`. Not supported as an analysis host: Windows, macOS, WSL (no usbmon / USB authorization), and containers (no direct USB control).

## Levels

- **required**: The toolkit cannot do its core job without it. Install aborts and usbf-doctor fails if missing.
- **recommended**: Tools still run without it, but silently lose coverage (reported by usbf-doctor and as 'Coverage gaps' in image reports).
- **optional**: Extra features only.

## Install everything by hand

`sudo bash install.sh` (or `sudo bash install_deps.sh`) does this for you. These are the equivalent manual commands for the required and recommended packages:

**Debian / Kali / Ubuntu (apt)**

```bash
sudo apt-get install -y python3 bash coreutils findutils tar adduser tshark wireshark-common udev kmod util-linux usbutils systemd mount sleuthkit file 7zip clamav clamav-freshclam yara bulk-extractor pipx mtools dosfstools fdisk ntfs-3g
sudo pipx install --global oletools
```

**Fedora (dnf)**

```bash
sudo dnf install -y python3 bash coreutils findutils tar wireshark-cli systemd-udev kmod util-linux usbutils systemd sleuthkit file 7zip clamav clamav-update yara pipx mtools dosfstools ntfs-3g ntfsprogs
sudo pipx install --global oletools
```

**Arch (pacman)**

```bash
sudo pacman -S --needed python bash coreutils findutils tar wireshark-cli lua systemd kmod util-linux usbutils sleuthkit file 7zip clamav yara python-pipx mtools dosfstools
sudo pipx install --global oletools
```

**openSUSE (zypper)**

```bash
sudo zypper install python3 bash coreutils findutils tar wireshark udev kmod util-linux usbutils systemd sleuthkit file 7zip clamav yara python3-pipx mtools dosfstools ntfs-3g ntfsprogs
sudo pipx install --global oletools
```

## Required

| Dependency | Commands | Used for | Debian / Kali / Ubuntu<br>(apt) | Fedora<br>(dnf) | Arch<br>(pacman) | openSUSE<br>(zypper) |
|---|---|---|---|---|---|---|
| **python3** | `python3` | All tools are Python (>= 3.8, standard library only - no pip packages) | `python3` | `python3` | `python` | `python3` |
| **bash** | `bash` | Installer, lockdown and self-test scripts (bash >= 4) | `bash` | `bash` | `bash` | `bash` |
| **coreutils** | `sha256sum`, `realpath`, `install`, `mktemp` | Hashing, staging and atomic deploy in the installer | `coreutils`<br>`findutils`<br>`tar` | `coreutils`<br>`findutils`<br>`tar` | `coreutils`<br>`findutils`<br>`tar` | `coreutils`<br>`findutils`<br>`tar` |
| **wireshark-cli** | `dumpcap`, `tshark` | usbmon packet capture (dumpcap) and capture analysis (tshark) *(apt: adduser is needed by wireshark-common's install script (missing on minimal images). pacman: lua is listed because Arch's wireshark-cli 5.0.0-1 links liblua.so.5.5 but only declares lua54 (packaging bug, Dec 2026))* | `adduser`<br>`tshark`<br>`wireshark-common` | `wireshark-cli` | `wireshark-cli`<br>`lua` | `wireshark` |
| **udev** | `udevadm` | Device event log during triage; reload of the read-only udev rule | `udev` | `systemd-udev` | `systemd` | `udev` |
| **kmod** | `modprobe` | Load the usbmon kernel module | `kmod` | `kmod` | `kmod` | `kmod` |
| **util-linux** | `blockdev` | Force USB block devices read-only (blockdev --setro) | `util-linux` | `util-linux` | `util-linux` | `util-linux` |
| **usbutils** | `lsusb` | Pick an isolated bus for the suspect (lsusb -t) | `usbutils` | `usbutils` | `usbutils` | `usbutils` |
| **sleuthkit** | `mmls`, `tsk_recover`, `fls`, `icat`, `fsstat`, `mactime` | User-space filesystem extraction incl. deleted files, NTFS alternate data streams, timeline | `sleuthkit` | `sleuthkit` | `sleuthkit` | `sleuthkit` |
| **file** | `file` | File type identification | `file` | `file` | `file` | `file` |

## Recommended

| Dependency | Commands | Used for | Debian / Kali / Ubuntu<br>(apt) | Fedora<br>(dnf) | Arch<br>(pacman) | openSUSE<br>(zypper) |
|---|---|---|---|---|---|---|
| **systemd** | `systemctl` | Stop udisks2 automount during lockdown | `systemd` | `systemd` | `systemd` | `systemd` |
| **losetup** | `losetup` | analyze_image --mount mode (read-only loop device) | `mount` | `util-linux` | `util-linux` | `util-linux` |
| **7zip** | `7z` | Expand nested archives / ISO / VHD (skipped silently if missing) | `7zip` or `p7zip-full` | `7zip` or `p7zip p7zip-plugins` | `7zip` or `p7zip` | `7zip` or `p7zip-full` |
| **clamav** | `clamscan`, `freshclam` | Antivirus scan of extracted files (needs ~1 GB+ RAM for signatures) | `clamav`<br>`clamav-freshclam` | `clamav`<br>`clamav-update` | `clamav` | `clamav` |
| **yara** | `yara` | YARA rules in rules/yara | `yara` | `yara` | `yara` | `yara` |
| **bulk_extractor** | `bulk_extractor` | Carve URLs/e-mails from unallocated and slack space of the raw image *(Packaged in Kali only (not in Debian or Ubuntu); elsewhere build from https://github.com/simsong/bulk_extractor)* | `bulk-extractor` | *not packaged* | *not packaged* | *not packaged* |
| **oletools** | `olevba` | Better VBA/XLM macro extraction (a built-in VBA parser is used otherwise) *(Installed system-wide with pipx (PyPI), not from distro packages)* | pipx: `oletools` | pipx: `oletools` | pipx: `oletools` | pipx: `oletools` |
| **pipx** | `pipx` | Installs oletools system-wide | `pipx` | `pipx` | `python-pipx` | `python3-pipx` |
| **mtools** | `mcopy` | Build the synthetic FAT32 test image (image tests SKIPPED otherwise) | `mtools` | `mtools` | `mtools` | `mtools` |
| **dosfstools** | `mkfs.vfat` | Build the synthetic FAT32 test image | `dosfstools` | `dosfstools` | `dosfstools` | `dosfstools` |
| **sfdisk** | `sfdisk` | Partition the synthetic test image | `fdisk` | `util-linux` | `util-linux` | `util-linux` |
| **ntfs-3g** | `mkntfs`, `ntfscp` | Build the synthetic NTFS test image with alternate data streams *(Arch's ntfs-3g package ships only the FUSE driver, not mkntfs/ntfscp, so the NTFS self-test is skipped there)* | `ntfs-3g` | `ntfs-3g`<br>`ntfsprogs` | *not packaged* | `ntfs-3g`<br>`ntfsprogs` |

## Optional

| Dependency | Commands | Used for | Debian / Kali / Ubuntu<br>(apt) | Fedora<br>(dnf) | Arch<br>(pacman) | openSUSE<br>(zypper) |
|---|---|---|---|---|---|---|
| **exiftool** | `exiftool` | Document/image metadata | `libimage-exiftool-perl` | `perl-Image-ExifTool` | `perl-image-exiftool` | `exiftool` |
| **pdfid** | `pdfid` | PDF keyword triage (the analyzer has its own PDF checks) | `pdfid` | *not packaged* | *not packaged* | *not packaged* |
| **binutils** | `strings` | Manual follow-up (strings, objdump) | `binutils` | `binutils` | `binutils` | `binutils` |
| **git** | `git` | Clone/update and versioned installs (install.sh --repo/--ref) | `git` | `git` | `git` | `git` |
| **qemu** | `qemu-system-x86_64` | usb_triage --imaging-mode vm (UAS-only devices) | `qemu-system-x86` | `qemu-system-x86-core` | `qemu-system-x86` | `qemu-x86` |
| **dc3dd** | `dc3dd` | Alternative forensic imager | `dc3dd` | *not packaged* | *not packaged* | *not packaged* |
| **ewf-tools** | `ewfacquire` | E01 (Expert Witness) images | `ewf-tools` | `libewf-tools` | `libewf` | `ewftools` |
| **aircrack-ng** | `airodump-ng` | RF/WiFi survey (SOP Step 1) | `aircrack-ng` | `aircrack-ng` | `aircrack-ng` | `aircrack-ng` |
| **bluez** | `bluetoothctl`, `btmon` | BLE survey (SOP Step 1) | `bluez` | `bluez` | `bluez`<br>`bluez-utils` | `bluez` |
| **usbguard** | `usbguard` | Optional long-term USB allow-listing on the analysis host | `usbguard` | `usbguard` | `usbguard` | `usbguard` |

## Python

Python **3.8 or newer**, **standard library only**: there are no pip requirements for the tools themselves. Modules used: `argparse`, `ctypes`, `csv`, `fcntl`, `grp`, `hashlib`, `ipaddress`, `json`, `pwd`, `resource`, `sqlite3`, `statistics`, `struct`, `subprocess`, `zipfile`, `zlib`. Some minimal Python builds omit `ctypes`, `sqlite3` or `zlib`; `usbf-doctor` checks for them.

oletools is the only PyPI package. It is optional (recommended), installed system-wide with pipx into `/opt/pipx`, with launchers in `/usr/local/bin`.

## Host and kernel requirements

| Requirement | Level | Check | Why |
|---|---|---|---|
| Linux kernel with USB authorization | required | /sys/bus/usb/devices/usb*/authorized_default and interface_authorized_default | Quarantine: new devices are enumerated but not configured and no driver binds (kernel >= 4.4) |
| usbfs (/dev/bus/usb) | required | /dev/bus/usb exists | User-space Bulk-Only/SCSI imager (kernel storage stack never touches the device) |
| usbmon | required | module or built-in | USB packet capture |
| drivers_autoprobe | recommended | /sys/bus/usb/drivers_autoprobe | Extra driver guard while imaging |
| Patched kernel | recommended | data/kernel_vulns.json | Kernel-mode imaging is refused on kernels with known USB-reachable bugs (e.g. CVE-2026-98232 USB2Shell); default user-space imaging is unaffected |
| Root (sudo) | required | for install, lockdown and live triage | sysfs authorization, usbmon, usbfs claim. Image analysis and the self-test run unprivileged. |
| RAM | recommended | >= 2 GB | ClamAV loads ~1 GB+ of signatures; bulk_extractor is memory-hungry. 512 MB devices: use a workstation for image analysis. |
| Disk space | required | >= device capacity (+ ~10 %) | Raw image per LUN plus extracted files |

## Changing dependencies

1. Edit `data/dependencies.json`. Every entry needs a `packages` value for apt, dnf, pacman and zypper (`[]` if not packaged). `a|b` means alternatives (first available wins), and `"a b"` means install both.
2. Run `python3 tools/gen_deps_doc.py` and commit both files. The self-test fails if they disagree.
3. On push to `main`, CI runs the installer and self-test in Debian, Ubuntu, Kali, Fedora, Arch and openSUSE containers, and republishes the wiki.
