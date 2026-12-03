#!/usr/bin/env bash
# Install dependencies on Kali / Debian / Ubuntu analysis hosts.
# Exit status: 0 = all REQUIRED packages installed, 1 = something required failed.
# Safe to re-run. Verify any time with: bin/check_deps.sh   (installed as usbf-doctor)
if [ -z "${BASH_VERSION:-}" ]; then exec bash "$0" "$@"; fi
set -uo pipefail
umask 022
# sudo's secure_path may lack /usr/local/bin or sbin: make tool lookups deterministic
export PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin${PATH:+:$PATH}"
[[ $EUID -eq 0 ]] || { echo "run with sudo: sudo bash $0" >&2; exit 1; }
command -v apt-get >/dev/null || { echo "apt-get not found (Debian/Kali/Ubuntu only)" >&2; exit 1; }

# REQUIRED: an install failure makes this script exit non-zero
PKGS=(
  python3                        # all tools
  tshark wireshark-common        # dumpcap + USB dissectors
  usbutils                       # lsusb
  udev kmod util-linux           # udevadm, modprobe, blockdev/losetup
  sleuthkit                      # mmls fls fsstat tsk_recover icat mactime
  file coreutils findutils tar
)
# RECOMMENDED: if missing, tools still run but lose coverage (reported by check_deps.sh)
RECOMMENDED=(
  bulk-extractor                 # raw-image URL/email carving
  clamav clamav-freshclam        # AV
  yara                           # rule scanning
  p7zip-full                     # nested archive / ISO / VHD expansion
  libimage-exiftool-perl binutils
  dosfstools mtools fdisk        # self-test image (mkfs.vfat, mcopy, sfdisk)
  ntfs-3g                        # self-test NTFS image with alternate data streams (mkntfs, ntfscp)
  pipx git
)
OPTIONAL=(python3-oletools pdfid dc3dd ewf-tools aircrack-ng bluez qemu-system-x86 usbguard)

export DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=a APT_LISTCHANGES_FRONTEND=none
# wait (up to 10 min) for unattended-upgrades / packagekit instead of failing on the dpkg lock;
# keep existing config files on upgrade instead of prompting
APT=(apt-get -y -qq -o DPkg::Lock::Timeout=600 -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold)

echo "[*] preparing apt"
# finish an interrupted dpkg run and repair broken dependencies (both no-ops on a healthy system)
dpkg --configure -a >/dev/null 2>&1 || echo "WARN: dpkg --configure -a reported problems"
"${APT[@]}" -f install >/dev/null 2>&1 || echo "WARN: apt-get -f install reported problems"
# allow non-root members of 'wireshark' to capture (answers the debconf prompt)
echo "wireshark-common wireshark-common/install-setuid boolean true" | debconf-set-selections 2>/dev/null || true
updated=0
for i in 1 2 3; do
  if "${APT[@]}" update >/dev/null 2>&1; then updated=1; break; fi
  echo "WARN: apt-get update failed (attempt $i/3) - retrying in 10s"; sleep 10
done
[[ $updated == 1 ]] || echo "WARN: apt-get update failed (offline / mirror / proxy? use: sudo -E) - using cached package lists"

available() { [[ -n $(apt-cache policy "$1" 2>/dev/null | sed -n 's/^ *Candidate: //p' | grep -v '(none)') ]]; }
installed() { dpkg-query -W -f='${db:Status-Status}' "$1" 2>/dev/null | grep -qx installed; }

# install a list: one transaction first (fast), then per package for whatever is still missing;
# each failing package is retried once. Prints the names that could not be installed.
install_list() {
  local todo=() p bad=()
  for p in "$@"; do installed "$p" || todo+=("$p"); done
  ((${#todo[@]})) || return 0
  "${APT[@]}" install "${todo[@]}" >/dev/null 2>&1 && return 0
  for p in "${todo[@]}"; do
    installed "$p" && continue
    if ! available "$p"; then bad+=("$p(not-in-apt-sources)"); continue; fi
    "${APT[@]}" install "$p" >/dev/null 2>&1 || { sleep 3; "${APT[@]}" install "$p" >/dev/null 2>&1; } || bad+=("$p")
  done
  ((${#bad[@]})) && printf '%s\n' "${bad[@]}"
  return 0
}

echo "[*] installing required packages"
mapfile -t failed_req < <(install_list "${PKGS[@]}")
echo "[*] installing recommended packages"
mapfile -t failed_rec < <(install_list "${RECOMMENDED[@]}")
echo "[*] installing optional packages"
mapfile -t failed_opt < <(install_list "${OPTIONAL[@]}")
((${#failed_opt[@]})) && echo "note: optional packages not installed: ${failed_opt[*]}"

# oletools (olevba) is not packaged in apt on current Kali/Debian: install it system-wide with
# pipx into /opt/pipx with launchers in /usr/local/bin, so root (triage) and the examiner both
# get it. Verify by running it, not just by looking for a file (catches dangling links).
olevba_ok() { olevba -h >/dev/null 2>&1; }
if ! olevba_ok; then
  echo "[*] installing oletools (olevba) system-wide with pipx"
  if ! command -v pipx >/dev/null; then
    failed_rec+=("oletools(pipx-missing)")
  else
    export PIPX_HOME=/opt/pipx PIPX_BIN_DIR=/usr/local/bin PIPX_GLOBAL_HOME=/opt/pipx PIPX_GLOBAL_BIN_DIR=/usr/local/bin
    { pipx install --global oletools || pipx install oletools; } >/dev/null 2>&1
    olevba_ok || { pipx reinstall --global oletools || pipx reinstall oletools; } >/dev/null 2>&1
    if olevba_ok; then echo "    olevba: $(command -v olevba)"
    else failed_rec+=("oletools(pipx-install-failed:offline-or-PyPI-blocked)"); fi
  fi
fi

if command -v freshclam >/dev/null; then
  echo "[*] updating ClamAV signatures"
  systemctl stop clamav-freshclam >/dev/null 2>&1
  # NotifyClamd errors only mean the clamd daemon isn't installed - we use clamscan, so hide them
  if ! freshclam --stdout 2>&1 | grep -v -e NotifyClamd -e 'clamd.conf'; then :; fi
  if ! compgen -G "/var/lib/clamav/*.c[vl]d" >/dev/null; then
    failed_rec+=("clamav-signatures(freshclam-failed:offline?)")
  fi
  systemctl start clamav-freshclam >/dev/null 2>&1
fi

# Let the examiner capture USB without being root (dumpcap group); takes effect at next login
if [[ -n ${SUDO_USER:-} && $SUDO_USER != root ]] && getent group wireshark >/dev/null; then
  id -nG "$SUDO_USER" | tr ' ' '\n' | grep -qx wireshark || {
    usermod -aG wireshark "$SUDO_USER" && echo "[*] added $SUDO_USER to group wireshark (log out/in to take effect)"; }
fi

((${#failed_rec[@]})) && echo "WARN: recommended items NOT installed (reduced coverage): ${failed_rec[*]}"
if ((${#failed_req[@]})); then
  echo "ERROR: required packages could not be installed: ${failed_req[*]}" >&2
  exit 1
fi
echo "[+] dependencies installed"
exit 0
