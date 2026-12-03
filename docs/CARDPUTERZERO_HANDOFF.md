# CardputerZero app: design handoff

**Audience:** the developer or AI agent building the CardputerZero app for usb-forensics.
**Status:** design brief. No app code exists yet. Written against usb-forensics **v1.0.0**.
**Read first:** [AGENTS.md](../AGENTS.md) (rules for all agents), [README](../README.md), [SOP](SOP.md), [Dependencies](DEPENDENCIES.md), and this whole document.

The goal is a **pocket USB triage station**. The suspect device plugs into an M5Stack
CardputerZero, which runs the same procedure as the Kali workstation: quarantine,
staged enumeration, capture, one-time imaging and RF survey. The heavy offline
analysis happens later on a workstation.

---

## 1. Decisions already made (don't re-litigate without the owner)

| # | Decision | Why |
|---|---|---|
| D1 | **The app is a thin wrapper and installer.** All forensic logic stays in [usb-forensics](https://github.com/JimGat/usb-forensics). | One audited code path. Fixes (e.g. new host-kernel CVEs) reach both the workstation and the handheld. A fork would drift and lose safety fixes. |
| D2 | **Separate repo for the app.** The app installs a **pinned tag** of usb-forensics with `install.sh --ref vX.Y.Z` and records the version it was tested with. | Reproducible field kit. The app and toolkit can be released independently. |
| D3 | **The integration contract is the CLI (`usbf-*`) plus the JSON reports.** Don't import Python modules from `bin/`; they are not a stable API. | Lets the toolkit refactor internals freely. |
| D4 | **Anything the app needs that is forensic goes into usb-forensics upstream** (new flags, JSON events, profiles), not into the app. | Keeps D1 true. See §6 for the planned changes. |
| D5 | **The handheld does triage, capture, imaging and the RF survey. Full image analysis runs on a workstation** (`usbf-image`), unless a "lite" profile is used. | 512 MB RAM: ClamAV needs ~1 GB+ for signatures, and bulk_extractor is heavy. See §3. |
| D6 | **Open source, Apache-2.0** (toolkit). The app may choose its own license; Apache-2.0 is suggested for consistency. | Owner decision. |
| D7 | **The safety invariants in §4 are non-negotiable.** The UI may hide complexity but must never weaken them. | The whole point of the tool. |

## 2. What usb-forensics provides (contract as of v1.0.0)

Installed by `sudo bash install.sh` to `/opt/usb-forensics`, with wrappers in
`/usr/local/bin`. If sudo's `secure_path` lacks that directory, the installer also
creates symlinks in a directory sudo searches. Every wrapper sets its own PATH.

| Command | Root | What the app uses it for |
|---|---|---|
| `usbf-doctor [--strict] [--quiet]` | no | Readiness screen. **Exit 0** = all required deps OK; **1** = a required dep is missing (`--strict`: also recommended). Human-readable output only (see U5). |
| `usbf-lockdown enable\|disable\|status` | yes | Quarantine on/off: `authorized_default=0`, `interface_authorized_default=0`, udisks2 stopped, read-only udev rule, `usbmon` loaded. |
| `usbf-triage --case ID [opts]` | yes | The live run. See below. |
| `usbf-image IMAGE.dd [--no-clam --no-bulk --out DIR]` | no | Offline image analysis (normally on the workstation). |
| `usbf-pcap CAPTURE.pcapng [--bus N --addr A,B]` | no | Re-analyze a capture. |
| `usbf-bot-imager ...` | yes | Called by triage; the app shouldn't need it directly. |
| `usbf-selftest` | no | Offline self-test. Exit 0 = pass. Prints `SKIP` lines for sections it could not run. |

**`usbf-triage` behaviour the app must handle:**
- Options: `--case`, `--out` (default `/opt/usb-forensics/cases`), `--examiner`, `--notes`,
  `--claimed {storage,cable,keyboard,mouse,hid,network,serial,hub,dock,devboard,phone,unknown}`,
  `--bus N`, `--plug-timeout` (300), `--pre-watch` (60), `--configure`, `--watch` (300),
  `--image`, `--imaging-mode {userspace,kernel,vm}` (default userspace), `--post-watch` (60),
  `--no-verify-pass`, `--no-capture`, `-y`.
- **It is interactive today.** It prints `PLUG THE SUSPECT DEVICE IN NOW` and waits up to
  `--plug-timeout` for the device. Before imaging it asks for confirmation unless **`-y`**
  is passed. `--imaging-mode vm` waits for Enter. At the end it prints
  `You may now UNPLUG the suspect device`. The app must pass `-y`, never use `vm` mode, and
  parse stdout until upstream adds JSON events (U1).
- **Exit status does not encode the verdict.** Read `triage_report.json`.
- Output tree (`<out>/<case>/`):
  - `triage_report.json` / `.md`: top-level keys `case, examiner, claimed, notes, host, kernel,
    tool, started_utc, finished_utc, phases[], devices{}, events[], imaging[],
    host_kernel_exposure, storage_protocol_findings, artifact_sha256`.
    - **Verdict:** `phases[-1].assessment.verdict` is one of `LOW|MEDIUM|HIGH|CRITICAL`
      (score ≥15/40/70). `assessment.capabilities` holds the booleans
      `hid, keyboard, mass_storage, network, serial, hub`.
  - `evidence/<case>_<port>_lun<N>.dd` + `.sha256`/`.md5`, and `evidence/usb_capture.pcapng`
    (+ `usb_capture_suspect_only.pcapng`).
  - `pcap_analysis/pcap_report.md`, `udev_monitor.log`, `triage.log`.
- `usbf-image` writes `<image>_analysis/image_report.json`. Its `verdict` is one of
  `MALICIOUS-INDICATORS|SUSPICIOUS|NO-STRONG-INDICATORS`, plus `coverage_gaps` (scanners that
  didn't run) and `domains_of_interest.txt` (defanged domains).

There is no `schema_version` field yet (U2). Treat unknown keys as optional.

## 3. Target hardware: M5Stack CardputerZero (verify on the real unit)

From M5Stack's docs and launch coverage (see References). Items marked **verify** are
unconfirmed or sources disagree.

| Fact | Consequence for the app |
|---|---|
| Raspberry Pi **CM0**, BCM2837 quad Cortex-A53 @1 GHz, **512 MB RAM**, microSD | Linux on arm64/armhf: the toolkit is Python + apt, so it should run (**verify with `usbf-doctor`**). RAM rules out ClamAV and bulk_extractor on the device (D5). |
| 1.9" display, 46-key keyboard | Minimal screens: one decision per screen, big verdict, no tables. **Verify** the resolution and how the keyboard is attached (USB HID on the internal hub, or GPIO/I2C?). If it's USB, it must stay authorized during lockdown (it is, since lockdown only affects *new* devices) and must not be flagged by triage. |
| **USB Host/Slave switch.** In Host mode, the CM0's single USB link feeds an internal **GL852G hub** that serves the USB-A port, the Type-C ports, the expansion-header USB, and the **SR9900A USB-Ethernet chip** | (a) The app must detect and require **Host mode** (**verify** that the state is readable in software). (b) The suspect **always shares a bus** with the internal hub, the Ethernet chip and maybe the keyboard: `--bus` isolation is impossible, so captures need address filtering (U4). (c) Wired Ethernet only exists in Host mode and must be off during triage. |
| Everything is USB 2.0, through one upstream link | Imaging ~20–35 MB/s at best. Show progress and an ETA. A 64 GB drive takes around 30–60 min. |
| 2.4 GHz Wi-Fi + Bluetooth 4.2/BLE onboard | Good for the **RF survey** (SOP Step 1): BLE scanning should work. The onboard Broadcom Wi-Fi probably **can't do monitor mode** without nexmon (**verify**). Use managed-mode scans, or an external adapter on a *separate* host. **All radios must be off (`rfkill block all`) during triage**: the host must be offline. |
| Battery (1500 or 1750 mAh, sources disagree) feeds the hub that powers the suspect | Warn on low battery before imaging. A **USB isolator is mandatory**: a USB Killer would destroy the handheld. |
| Images go to microSD | Check free space ≥ the device's capacity before imaging (the imager stops at free space). Recommend a large, fast card. Evidence integrity relies on the SHA-256 sidecars. |

## 4. Safety invariants (the app must preserve all of these)

1. **Lockdown before plug-in.** Never prompt to plug in unless `usbf-lockdown status` shows quarantine active.
2. **Never mount, auto-open or browse the suspect's filesystem** on the handheld. No file manager integration.
3. **Imaging mode is always `userspace`.** Never offer `kernel`, never pass `--force-kernel-imaging`, and don't offer `vm` (no VM on this hardware).
4. **One connection only.** After triage, tell the user to bag the device. No "retry" that reconnects the same device without an explicit, logged decision.
5. **Radios off during triage**, back on only after the suspect is unplugged and the case is closed.
6. **Never resolve, fetch or open URLs**, and never display them clickable. Show only the defanged form.
7. **Never execute extracted files.** The handheld shouldn't extract them at all (D5).
8. **Evidence is append-only:** no in-app delete of case folders, no editing of images. Exports copy and include the hash sidecars.
9. **Report honestly:** show skipped checks and coverage gaps, never "SAFE". Use "No indicators observed", as the SOP does.
10. **Known Clean hand-back (SOP Step 4b)** happens on a workstation, never by writing to the suspect.

## 5. Suggested app flow

`Doctor` → `New case` (ID, examiner, claimed type) → `RF baseline` (radios on, device **not**
powered) → `RF with device powered` (power-only port or cable) → `Radios off + lockdown` →
`Plug in` (live phase: A unauthorized → B configured → C imaging, with progress) →
`Verdict` (LOW/MEDIUM/HIGH/CRITICAL + capabilities + top findings) → `Unplug and bag` →
`Export` (copy the case to an external drive or the network *after* lockdown is disabled and the suspect is gone).

## 6. Planned usb-forensics changes the app needs (do these upstream first)

| ID | Change | Acceptance |
|---|---|---|
| U1 | `usbf-triage --events-json`: one JSON object per line on stdout (`phase`, `waiting_for_plug`, `device`, `finding`, `progress {bytes, total, rate}`, `verdict`, `unplug_now`, `done`), and **no interactive prompts** in that mode | The app never parses free text. A test feeds a mock run and validates the events. |
| U2 | `schema_version` in `triage_report.json` and `image_report.json`, documented in `docs/` | The app refuses unknown major versions. |
| U3 | `--profile lite` (or auto when RAM < 1 GB): skip ClamAV and bulk_extractor and record them in `coverage_gaps` | Runs on 512 MB without the OOM killer. Gaps are visible in the report. |
| U4 | Shared-bus mode: recognize the CardputerZero's internal hub, Ethernet chip and keyboard as **host infrastructure** (allowlist by sysfs path and VID:PID), exclude them from scoring, and filter the capture to the suspect's addresses | Plugging in a benign drive gives LOW, with no "hidden hub" finding from the internal hub. |
| U5 | `usbf-doctor --json` plus device checks: Host/Slave mode, radio state (`rfkill`), free space on the case path, battery | The app renders the readiness screen from JSON. |
| U6 | Non-zero exit codes for triage aborts (no device, quarantine failed, imaging error), distinct from the verdict | The app can tell a tool failure from a device verdict. |

## 7. Open questions (answer on real hardware first)

1. Does `usbf-doctor` pass on the CardputerZero's OS image? Which arm packages are missing (e.g. `bulk-extractor`)?
2. Is the Host/Slave switch state readable from software (GPIO, or `dwc2` dr_mode)?
3. How is the built-in keyboard attached? Its VID:PID and sysfs path (needed for U4).
4. Does the kernel have `usbmon`, `authorized_default` and `drivers_autoprobe`? What is the kernel version against `data/kernel_vulns.json`?
5. Does the onboard Wi-Fi support monitor mode? If not, document the managed-scan limitations.
6. Which UI stack does M5Stack ship for CardputerZero apps, and how are apps packaged and launched (root privileges)?
7. Real imaging throughput through the internal hub, and battery drain while powering a drive.

## 8. Working conventions

The repo-wide agent rules are in [`AGENTS.md`](../AGENTS.md); read them first. The most
important one:

> **The wiki is regenerated automatically on every push to `main`. Any branding applied
> directly in the wiki will be overwritten on the next push. Branding has to go into the
> generator (`tools/build_wiki.py`) or the repo docs.**

- **Toolkit repo:** https://github.com/JimGat/usb-forensics. Self-test: `bash tests/run_tests.sh`
  (all sections must run with no `SKIP`). `tests/test_bot_imager.py` has a mock USB mass-storage
  device for imager work without hardware.
- **Docs:** `docs/SOP.md` is the source of truth. The wiki is generated by
  `tools/publish_wiki.sh`; never edit the wiki by hand.
- **Never commit evidence** (`cases/`, images, captures). `.gitignore` covers it. Use
  synthetic test data only.
- **Root steps:** the owner's development host requires a sudo password, so agents can't run
  root commands; ask the owner to run them and paste the output. Its sudo `secure_path`
  excludes `/usr/local/bin`, and the installer handles that.
- **Outward-facing actions** (pushing, publishing, creating repos or releases) need the
  owner's explicit go-ahead.
- Commit with the owner's GitHub noreply identity, not a work email.

## References

- CardputerZero docs: https://docs.m5stack.com/en/CardputerZero
- LinuxGizmos preview: https://linuxgizmos.com/m5stack-previews-cardputerzero-handheld-raspberry-pi-cm0-system/
- OpenELAB product page / guide: https://openelab.io/a/s/products/m5stack-cardputer-zero-linux-handheld-computer ,
  https://openelab.io/blogs/learn/m5stack-cardputer-zero-pocket-linux-computer-guide
- M5Stack launch post: https://shop.m5stack.com/blogs/news/m5stack-launches-cardputerzero-a-pocket-sized-linux-computer-for-makers-and-developers
