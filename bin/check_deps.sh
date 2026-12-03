#!/usr/bin/env bash
# usb-forensics dependency / host-readiness check ("usbf-doctor").
#
#   check_deps.sh            human-readable report, exit 1 if anything REQUIRED is missing
#   check_deps.sh --strict   also exit 1 if anything RECOMMENDED is missing
#   check_deps.sh --quiet    only print problems
#   check_deps.sh --no-host  skip host kernel/USB capability checks (containers, CI, analysis-only boxes)
#
# What is checked comes from data/dependencies.json (see docs/DEPENDENCIES.md).
#
# Levels:
#   REQUIRED     the toolkit cannot do its core job without it
#   RECOMMENDED  a tool runs without it but silently loses coverage (e.g. no AV scan)
#   OPTIONAL     extra features (VM imaging, RF survey, E01 imaging, ...)
set -uo pipefail
# sudo's secure_path may lack /usr/local/bin or sbin: look where the tools actually live
export PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin${PATH:+:$PATH}"
STRICT=0 QUIET=0 HOST=1
for a in "$@"; do
  case "$a" in
    --strict) STRICT=1 ;; --quiet) QUIET=1 ;; --no-host) HOST=0 ;;
    -h|--help) sed -n '2,15p' "$0"; exit 0 ;;
    *) echo "unknown option $a" >&2; exit 2 ;;
  esac
done
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
miss_req=() miss_rec=() miss_opt=()

ok()   { [[ $QUIET == 1 ]] || printf '  \033[32m[ok]\033[0m   %-22s %s\n' "$1" "$2"; }
bad()  { # level name pkg why
  local col tag
  case "$1" in REQUIRED) col=31 tag=MISSING; miss_req+=("$3") ;;
               RECOMMENDED) col=33 tag=missing; miss_rec+=("$3") ;;
               *) col=36 tag=optional; miss_opt+=("$3"); [[ $QUIET == 1 ]] && return ;; esac
  printf '  \033[%sm[%s]\033[0m %-22s %s (%s; %s: %s)\n' "$col" "$tag" "$2" "$4" "$1" "$PM" "$3"
}
cmd() { # level command package purpose
  if command -v "$2" >/dev/null 2>&1; then ok "$2" "$4"; else bad "$1" "$2" "$3" "$4"; fi
}
PM=apt
for c in apt-get:apt dnf:dnf pacman:pacman zypper:zypper; do
  command -v "${c%%:*}" >/dev/null 2>&1 && { PM="${c#*:}"; break; }
done
section() { [[ $QUIET == 1 ]] || printf '\n\033[1m%s\033[0m\n' "$1"; }

section "Core runtime"
if command -v python3 >/dev/null; then
  if python3 -c 'import sys; sys.exit(sys.version_info < (3, 8))'; then
    ok python3 "$(python3 -V 2>&1)"
    # stdlib modules the tools import (minimal/stripped Pythons sometimes lack some)
    if mods=$(python3 - <<'PY' 2>&1
import importlib, sys
bad = [m for m in ("ctypes", "zlib", "zipfile", "hashlib", "sqlite3", "statistics", "ipaddress", "pwd", "grp",
                   "resource", "fcntl", "csv", "json") if importlib.util.find_spec(m) is None]
print(" ".join(bad)); sys.exit(1 if bad else 0)
PY
    ); then ok "python3 stdlib" "ctypes, zlib, zipfile, hashlib, ..."
    else bad REQUIRED "python3 stdlib" "python3-full" "missing modules: $mods"; fi
  else
    bad REQUIRED python3 python3 "need Python >= 3.8, found $(python3 -V 2>&1)"
  fi
else
  bad REQUIRED python3 python3 "all tools are Python"
fi
# every command in data/dependencies.json, grouped by section
if command -v python3 >/dev/null && [[ -f $ROOT/bin/deps.py ]]; then
  cur=""
  while IFS=$'\t' read -r level title command id purpose pkgs; do
    [[ $command == python3 ]] && continue            # checked in detail above
    if [[ $title != "$cur" && $title != "Core runtime" ]]; then section "$title"; cur="$title"; fi
    cmd "${level^^}" "$command" "$pkgs" "$purpose"
  done < <(python3 "$ROOT/bin/deps.py" checks "$PM")
else
  bad REQUIRED "deps.py" "(repo file)" "bin/deps.py or python3 missing - cannot read data/dependencies.json"
fi

section "Data quality"
if command -v clamscan >/dev/null; then
  if compgen -G "/var/lib/clamav/*.c[vl]d" >/dev/null; then
    newest=$(find /var/lib/clamav -maxdepth 1 -name '*.c[vl]d' -printf '%T@\n' | sort -n | tail -1)
    age=$(( ( $(date +%s) - ${newest%.*} ) / 86400 ))
    if (( age > 14 )); then bad RECOMMENDED "ClamAV signatures" clamav-freshclam "$age days old - run: sudo freshclam"
    else ok "ClamAV signatures" "$age day(s) old"; fi
  else
    bad RECOMMENDED "ClamAV signatures" clamav-freshclam "no signature DB - scans find nothing; run: sudo freshclam"
  fi
fi
if command -v yara >/dev/null; then
  if compgen -G "$ROOT/rules/yara/*.yar*" >/dev/null; then
    if yara -w "$ROOT"/rules/yara/*.yar* /dev/null >/dev/null 2>&1; then ok "YARA rules" "compile"
    else bad RECOMMENDED "YARA rules" yara "rules in $ROOT/rules/yara do not compile with this yara version"; fi
  fi
fi
if [[ -f $ROOT/data/kernel_vulns.json ]] && python3 -c "import json,sys; json.load(open(sys.argv[1]))" "$ROOT/data/kernel_vulns.json" 2>/dev/null
then ok "kernel_vulns.json" "valid"; else bad REQUIRED "kernel_vulns.json" "(repo file)" "missing or invalid JSON"; fi
if [[ -f $ROOT/data/suspicious_usb_ids.json ]] && python3 -c "import json,sys; json.load(open(sys.argv[1]))" "$ROOT/data/suspicious_usb_ids.json" 2>/dev/null
then ok "suspicious_usb_ids.json" "valid"; else bad REQUIRED "suspicious_usb_ids.json" "(repo file)" "missing or invalid JSON"; fi

if [[ $HOST == 1 ]]; then
section "Host kernel capabilities"
if compgen -G "/sys/bus/usb/devices/usb*/authorized_default" >/dev/null; then ok "USB authorization" "authorized_default present"
else bad REQUIRED "USB authorization" "(kernel)" "no /sys/bus/usb/devices/usb*/authorized_default - quarantine impossible"; fi
if compgen -G "/sys/bus/usb/devices/usb*/interface_authorized_default" >/dev/null; then ok "interface authorization" "present"
else bad REQUIRED "interface authorization" "(kernel >= 4.4)" "interface_authorized_default missing"; fi
if [[ -d /dev/bus/usb ]]; then ok "usbfs" "/dev/bus/usb (user-space imager)"
else bad REQUIRED usbfs "(kernel)" "/dev/bus/usb missing - user-space imaging impossible"; fi
if lsmod 2>/dev/null | grep -q '^usbmon' || [[ -d /sys/kernel/debug/usb/usbmon ]] \
   || modinfo usbmon >/dev/null 2>&1 || /usr/sbin/modinfo usbmon >/dev/null 2>&1 \
   || grep -qs 'usbmon' "/lib/modules/$(uname -r)/modules.builtin"; then ok usbmon "available"
else bad REQUIRED usbmon "(kernel module)" "usbmon not available - no USB capture"; fi
if [[ -f /sys/bus/usb/drivers_autoprobe ]]; then ok "drivers_autoprobe" "present (driver guard)"
else bad RECOMMENDED "drivers_autoprobe" "(kernel)" "missing - weaker driver guard while imaging"; fi
if command -v python3 >/dev/null && [[ -f $ROOT/bin/scsi_checks.py ]]; then
  python3 - "$ROOT" "$QUIET" <<'PY'
import sys, platform
sys.path.insert(0, sys.argv[1] + "/bin")
import scsi_checks as sc
for e in sc.kernel_exposure(platform.release()):
    if e["status"] == "vulnerable":
        print(f"  \033[33m[warn]\033[0m   {e['cve']:22} kernel {platform.release()} VULNERABLE - {e['detail']}"
              " (kernel-mode imaging refused; patch the kernel)")
    elif sys.argv[2] != "1":
        print(f"  \033[32m[ok]\033[0m   {e['cve']:22} kernel {platform.release()}: {e['status']}")
PY
fi
fi  # HOST

echo
if ((${#miss_req[@]})); then
  echo -e "\033[1;31mREQUIRED dependencies missing:\033[0m $(printf '%s\n' "${miss_req[@]}" | sort -u | tr '\n' ' ')"
fi
if ((${#miss_rec[@]})); then
  echo -e "\033[1;33mRecommended missing (reduced coverage):\033[0m $(printf '%s\n' "${miss_rec[@]}" | sort -u | tr '\n' ' ')"
fi
if ((${#miss_req[@]} + ${#miss_rec[@]})); then
  echo "Fix: sudo bash $ROOT/install_deps.sh    (installs everything above with $PM, incl. oletools via pipx)"
fi
if ((${#miss_req[@]})); then exit 1; fi
if ((STRICT && ${#miss_rec[@]})); then exit 1; fi
[[ $QUIET == 1 ]] || echo -e "\033[1;32mAll required dependencies satisfied.\033[0m"
exit 0
