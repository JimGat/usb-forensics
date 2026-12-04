#!/usr/bin/env bash
# Offline self-test (no root, no USB hardware needed).
# Needs: tshark, sleuthkit, mkfs.vfat, mtools (mcopy/mdel), sfdisk, ntfs-3g (mkntfs/ntfscp). Check with bin/check_deps.sh.
# USBF_REQUIRE_ALL_TESTS=1 makes skipped sections fail (exit 3).
set -euo pipefail
export PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin${PATH:+:$PATH}"
cd "$(dirname "$0")/.."
# All scratch output goes to a private temp dir, so the suite also works from a root-owned
# install (/opt/usb-forensics) run by a normal user, and never leaves stale files behind.
export PYTHONDONTWRITEBYTECODE=1 LC_ALL=C.UTF-8
WORK="$(mktemp -d "${TMPDIR:-/tmp}/usbf-selftest.XXXXXX")"
[[ ${USBF_TEST_KEEP:-0} == 1 ]] && echo "(keeping test output in $WORK)" || trap 'rm -rf "$WORK"' EXIT
T="$WORK/tmp" O="$WORK/out"; mkdir -p "$T" "$O"
fail=0 skipped=0
check() { if grep -qE "$2" "$1"; then echo "  PASS: $3"; else echo "  FAIL: $3"; fail=1; fi; }

echo "[0] dependency data (data/dependencies.json) and generated docs"
if python3 bin/deps.py validate >/dev/null; then echo "  PASS: data/dependencies.json valid"; else echo "  FAIL: data/dependencies.json invalid"; python3 bin/deps.py validate; fail=1; fi
if python3 tools/gen_deps_doc.py --check >/dev/null; then echo "  PASS: docs/DEPENDENCIES.md in sync"; else echo "  FAIL: docs/DEPENDENCIES.md out of date (run tools/gen_deps_doc.py)"; fail=1; fi
for pm in apt dnf pacman zypper; do
  n=$(python3 bin/deps.py packages required $pm | wc -l)
  [[ $n -gt 0 ]] && echo "  PASS: required packages defined for $pm ($n)" || { echo "  FAIL: no required packages for $pm"; fail=1; }
done

echo "[0b] PinZero branding and CLI output compatibility"
python3 tests/test_branding.py || fail=1

echo "[1] descriptor parser + risk scoring (synthetic + this host's devices)"
python3 tests/test_triage_logic.py || fail=1

echo "[2] USB capture analyzer on synthetic BadUSB capture"
python3 tests/make_test_pcap.py "$T/badusb.pcap" >/dev/null
python3 bin/usb_pcap_analyze.py "$T/badusb.pcap" --out "$O/pcap" >/dev/null
R="$O/pcap/pcap_report.md"
check "$R" "identities in order \['0781:5567', '046d:c31c'\]" "mode switch storage -> keyboard"
check "$R" "inhuman typing speed" "keystroke injection speed"
check "$R" "hotkey GUI\+R" "Win+R hotkey"
check "$R" "vendor/unknown SCSI opcode 0xd8" "vendor SCSI command"
check "$R" "START STOP UNIT" "eject / modeswitch trigger"
check "$R" "hxxp://kbd\[.\]evil\[.\]example" "typed URL defanged"

echo "[2b] capture analyzer on hostile mass-storage firmware (incl. CVE-2026-98232 / USB2Shell chain)"
python3 tests/make_test_pcap.py "$T/hostile.pcap" hostile-scsi >/dev/null
python3 bin/usb_pcap_analyze.py "$T/hostile.pcap" --out "$O/hostile" >/dev/null
R="$O/hostile/pcap_report.md"
check "$R" "CRITICAL.*CVE-2026-98232 \(USB2Shell\) exploit chain observed" "USB2Shell exploit chain correlated"
check "$R" "advertises Command Duration Limits" "CDL advertisement flagged"
check "$R" "shorter than the 8-byte header" "MODE SENSE length wrap flagged"
check "$R" "block size 0" "READ CAPACITY block size 0"
check "$R" "invalid CSW signature" "bad CSW signature"
check "$R" "residue .* exceeds requested" "CSW residue overflow"
check "$R" "babble/EOVERFLOW" "bulk babble"
check "$R" "GET MAX LUN = 99" "GET MAX LUN out of range"
check "$R" "unsolicited bulk IN" "unsolicited data"
check "$R" "shell command metacharacters" "shell-injection in USB strings"

echo "[2c] user-space Bulk-Only imager against simulated benign + hostile devices"
python3 tests/test_bot_imager.py 2>/dev/null || fail=1

echo "[2d] host kernel exposure lookup"
python3 - <<'PY' || fail=1
import sys; sys.path.insert(0, "bin"); import scsi_checks as s
cases = {"7.2.3": "vulnerable", "7.2.8": "fixed", "6.6.157": "vulnerable", "6.6.158": "fixed", "6.1.150": "not-affected",
         "6.9.1": "vulnerable", "7.3.0-rc1": "vulnerable", "7.3.1": "fixed", "6.12.112-amd64": "fixed"}
bad = [(k, s.kernel_exposure(k)[0]["status"]) for k, v in cases.items() if s.kernel_exposure(k)[0]["status"] != v]
print("  PASS: CVE-2026-98232 kernel version matrix" if not bad else f"  FAIL: kernel matrix {bad}")
sys.exit(1 if bad else 0)
PY

echo "[3] image analyzer on synthetic FAT32 image"
if command -v mcopy >/dev/null && command -v mkfs.vfat >/dev/null; then
  python3 tests/make_test_image.py "$T/test.dd" >/dev/null
  (cd "$T" && sha256sum test.dd > test.dd.sha256)
  python3 bin/analyze_image.py "$T/test.dd" --out "$O/img" --no-bulk --no-clam >/dev/null
  R="$O/img/image_report.md"
  check "$R" "autorun.inf: open=setup.exe" "autorun.inf"
  check "$R" "VBA module 'ThisDocument'" "VBA macro source recovered"
  check "$R" "REMOTE TEMPLATE" "remote template injection"
  check "$R" "PDF JavaScript" "PDF JavaScript"
  check "$R" "double extension" "double extension"
  check "$R" "\.jpg file is actually pe" "type mismatch"
  check "$R" "NTLM" "UNC NTLM-leak desktop.ini"
  check "$R" "decoded base64 contains" "PowerShell -enc decoded"
  check "$R" "Coverage gaps" "skipped scanners reported as coverage gaps"
  check "$O/img/domains_of_interest.txt" "deleted-drop\[.\]example\[.\]org" "URL from deleted file"
  check "$O/img/domains_of_interest.txt" "b64\[.\]hidden-c2\[.\]example" "URL from decoded base64"
  check "$O/img/domains_of_interest.txt" "payload\[.\]test-evil\[.\]example" "URL from VBA"
  if grep -q "w3\[.\]org" "$O/img/domains_of_interest.txt"; then echo "  FAIL: namespace noise filtered"; fail=1; else echo "  PASS: namespace noise filtered"; fi
else
  echo "  SKIP: [3] image analyzer tests NOT RUN - install mtools + dosfstools"
  skipped=1
fi
echo "[3b] image analyzer on synthetic NTFS image with alternate data streams"
if command -v mkntfs >/dev/null && command -v ntfscp >/dev/null && command -v fls >/dev/null; then
  python3 tests/make_test_ntfs.py "$T/ntfs.dd" >/dev/null
  python3 bin/analyze_image.py "$T/ntfs.dd" --out "$O/ntfs" --no-bulk --no-clam >/dev/null
  R="$O/ntfs/image_report.md"
  check "$R" "HIGH .*EXECUTABLE \(PE\) hidden in an NTFS alternate data stream" "executable hidden in ADS -> HIGH"
  check "$R" "HIGH \| script \| .*__cfg.*web download" "PowerShell cradle inside an ADS analyzed as a script"
  check "$R" "Mark-of-the-Web: downloaded from zone Internet" "Zone.Identifier provenance parsed"
  check "$R" "INFO \| ntfs-ads \| .photo.txt. \| alternate data stream 'SmartScreen'" "benign Windows stream stays INFO"
  check "$O/ntfs/domains_of_interest.txt" "ads-c2\[.\]example" "URL from inside an ADS"
  check "$O/ntfs/domains_of_interest.txt" "dl\[.\]ads-zone\[.\]example" "Mark-of-the-Web HostUrl"
else
  echo "  SKIP: [3b] NTFS/ADS tests NOT RUN - install ntfs-3g (mkntfs, ntfscp) + sleuthkit"
  skipped=1
fi
[[ $fail == 0 ]] || { echo "SOME TESTS FAILED"; exit 1; }
if [[ $skipped == 1 ]]; then
  echo "TESTS PASSED, BUT SOME SECTIONS WERE SKIPPED (missing dependencies - run bin/check_deps.sh)"
  if [[ ${USBF_REQUIRE_ALL_TESTS:-0} == 1 ]]; then exit 3; fi
else
  echo "ALL TESTS PASSED"
fi
exit 0
