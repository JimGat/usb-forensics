#!/usr/bin/env bash
# Install usb-forensics dependencies. Package lists come from data/dependencies.json
# (see docs/DEPENDENCIES.md) - don't hard-code packages here.
#
# Supported: apt (Debian/Kali/Ubuntu/Raspberry Pi OS - primary), dnf (Fedora),
#            pacman (Arch), zypper (openSUSE). Others: install packages by hand,
#            then run bin/check_deps.sh.
# Exit status: 0 = all REQUIRED packages installed, 1 = something required failed.
# Safe to re-run.
# Env: USBF_SKIP_FRESHCLAM=1  skip the ClamAV signature download (CI)
#      USBF_LEVELS="required recommended optional"  what to install (default: all three)
if [ -z "${BASH_VERSION:-}" ]; then exec bash "$0" "$@"; fi
set -uo pipefail
umask 022
# sudo's secure_path may lack /usr/local/bin or sbin: make tool lookups deterministic
export PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin${PATH:+:$PATH}"
HERE="$(cd "$(dirname "$0")" && pwd)"
# package manager output is kept (not discarded) so failures can be explained
PM_LOG="$(mktemp "${TMPDIR:-/tmp}/usbf-pkg.XXXXXX.log")"
[[ $EUID -eq 0 ]] || { echo "run as root: sudo bash $0" >&2; exit 1; }
LEVELS=(${USBF_LEVELS:-required recommended optional})

# ---- package manager abstraction ---------------------------------------------------
if   command -v apt-get >/dev/null; then PM=apt
elif command -v dnf     >/dev/null; then PM=dnf
elif command -v pacman  >/dev/null; then PM=pacman
elif command -v zypper  >/dev/null; then PM=zypper
else
  echo "No supported package manager (apt-get, dnf, pacman, zypper)." >&2
  echo "Install the packages listed in docs/DEPENDENCIES.md by hand, then run bin/check_deps.sh." >&2
  exit 1
fi
[[ -r /etc/os-release ]] && OS="$(. /etc/os-release; echo "${PRETTY_NAME:-$ID}")" || OS="unknown"
echo "[*] $OS - package manager: $PM"
[[ $PM == apt ]] || echo "    note: $PM support is tested in CI containers only; apt is the primary platform"

export DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=a APT_LISTCHANGES_FRONTEND=none
# apt: wait (10 min) for unattended-upgrades instead of failing on the dpkg lock; keep config files
APT=(apt-get -y -qq -o DPkg::Lock::Timeout=600 -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold)

wait_pacman_lock() {
  local i=0
  while [[ -e /var/lib/pacman/db.lck ]] && ((i < 120)); do sleep 5; ((i++)); done
}

pm_prepare() {
  case $PM in
    apt)
      # finish an interrupted dpkg run and repair broken dependencies (no-ops on a healthy system)
      dpkg --configure -a >/dev/null 2>&1 || echo "WARN: dpkg --configure -a reported problems"
      "${APT[@]}" -f install >/dev/null 2>&1 || echo "WARN: apt-get -f install reported problems"
      # allow non-root members of 'wireshark' to capture (answers the debconf prompt)
      echo "wireshark-common wireshark-common/install-setuid boolean true" | debconf-set-selections 2>/dev/null || true
      # wireshark-common's postinst runs addgroup but doesn't depend on adduser; minimal images
      # (e.g. Kali containers) lack it and the postinst then fails - install it first
      command -v addgroup >/dev/null || "${APT[@]}" install adduser >>"$PM_LOG" 2>&1 || true
      ;;
  esac
}

pm_refresh() {
  case $PM in
    apt)    "${APT[@]}" update ;;
    dnf)    dnf -y -q makecache ;;
    # Arch does not support partial upgrades: sync AND upgrade, or installs can break
    pacman) wait_pacman_lock; pacman -Syu --noconfirm --needed ;;
    zypper) zypper --non-interactive --gpg-auto-import-keys --quiet refresh ;;
  esac
}

# install one or more packages in a single transaction (quiet)
pm_install() {
  case $PM in
    apt)    "${APT[@]}" install "$@" ;;
    dnf)    dnf -y -q install "$@" ;;
    pacman) wait_pacman_lock; pacman -S --noconfirm --needed "$@" ;;
    zypper) zypper --non-interactive --quiet install --auto-agree-with-licenses --no-recommends "$@" ;;
  esac >>"$PM_LOG" 2>&1
}

pm_installed() {
  case $PM in
    apt)    dpkg-query -W -f='${db:Status-Status}' "$1" 2>/dev/null | grep -qx installed ;;
    dnf|zypper) rpm -q --whatprovides "$1" >/dev/null 2>&1 ;;
    pacman) pacman -Qq "$1" >/dev/null 2>&1 ;;
  esac
}

pm_available() {
  case $PM in
    apt)    [[ -n $(apt-cache policy "$1" 2>/dev/null | sed -n 's/^ *Candidate: //p' | grep -v '(none)') ]] ;;
    dnf)    dnf -q list --available "$1" >/dev/null 2>&1 || pm_installed "$1" ;;
    pacman) pacman -Si "$1" >/dev/null 2>&1 ;;
    zypper) zypper --non-interactive --quiet info "$1" 2>/dev/null | grep -q '^Name' ;;
  esac
}

# Install a list of specs. A spec is "pkg", "pkg1 pkg2" (installed together) or
# "altA|altB pkgB2" (first alternative that is available wins).
# Prints the specs that could not be installed (one per line).
install_specs() {
  local spec alt ok p
  local -a pkgs alts first=()
  # fast path: one transaction with the first alternative of every spec
  for spec in "$@"; do read -ra pkgs <<<"${spec%%|*}"; first+=("${pkgs[@]}"); done
  local todo=()
  for p in "${first[@]}"; do pm_installed "$p" || todo+=("$p"); done
  if ((${#todo[@]} == 0)) || pm_install "${todo[@]}"; then
    # verify per spec below anyway (cheap: everything is installed now)
    :
  fi
  # slow path: per spec, with alternatives and one retry
  for spec in "$@"; do
    ok=0
    IFS='|' read -ra alts <<<"$spec"
    for alt in "${alts[@]}"; do
      read -ra pkgs <<<"$alt"
      local all=1
      for p in "${pkgs[@]}"; do pm_installed "$p" || { all=0; break; }; done
      if ((all)); then ok=1; break; fi
      local avail=1
      for p in "${pkgs[@]}"; do pm_available "$p" || { avail=0; break; }; done
      ((avail)) || continue
      if pm_install "${pkgs[@]}" || { sleep 3; pm_install "${pkgs[@]}"; }; then ok=1; break; fi
    done
    ((ok)) || printf '%s\n' "$spec"
  done
  return 0
}

# ---- bootstrap python3 (needed to read data/dependencies.json) ------------------------
echo "[*] preparing $PM"
pm_prepare
refreshed=0
for i in 1 2 3; do
  if pm_refresh >/dev/null 2>&1; then refreshed=1; break; fi
  echo "WARN: package index refresh failed (attempt $i/3) - retrying in 10s"; sleep 10
done
((refreshed)) || echo "WARN: refresh failed (offline / mirror / proxy? use: sudo -E) - using cached package lists"
if ! command -v python3 >/dev/null; then
  py=python3; [[ $PM == pacman ]] && py=python
  pm_install "$py" || { echo "ERROR: could not install python3 (required)" >&2; exit 1; }
fi
DEPS_PY=(python3 "$HERE/bin/deps.py")
"${DEPS_PY[@]}" validate >/dev/null || { echo "ERROR: data/dependencies.json is invalid:" >&2; "${DEPS_PY[@]}" validate >&2; exit 1; }

# ---- packages ------------------------------------------------------------------------------
declare -A FAILED=()
for level in "${LEVELS[@]}"; do
  mapfile -t specs < <("${DEPS_PY[@]}" packages "$level" "$PM")
  ((${#specs[@]})) || continue
  echo "[*] installing $level packages (${#specs[@]})"
  mapfile -t bad < <(install_specs "${specs[@]}")
  if ((${#bad[@]})) && [[ $PM == apt ]]; then
    # a failed maintainer script leaves packages unconfigured: finish them and re-check once
    dpkg --configure -a >>"$PM_LOG" 2>&1 || true
    mapfile -t bad < <(install_specs "${bad[@]}")
  fi
  FAILED[$level]="${bad[*]:-}"
done
[[ -n ${FAILED[optional]:-} ]] && echo "note: optional packages not installed: ${FAILED[optional]}"

# ---- pipx (PyPI) tools: system-wide in /opt/pipx with launchers in /usr/local/bin -----------
pipx_failed=()
for level in "${LEVELS[@]}"; do
  [[ $level == optional ]] && continue
  while read -r pkg; do
    [[ -n $pkg ]] || continue
    probe=""; [[ $pkg == oletools ]] && probe="olevba"
    if [[ -n $probe ]] && "$probe" -h >/dev/null 2>&1; then continue; fi
    echo "[*] installing $pkg system-wide with pipx"
    if ! command -v pipx >/dev/null; then pipx_failed+=("$pkg(pipx-missing)"); continue; fi
    export PIPX_HOME=/opt/pipx PIPX_BIN_DIR=/usr/local/bin PIPX_GLOBAL_HOME=/opt/pipx PIPX_GLOBAL_BIN_DIR=/usr/local/bin
    { pipx install --global "$pkg" || pipx install "$pkg"; } >/dev/null 2>&1
    if [[ -n $probe ]] && ! "$probe" -h >/dev/null 2>&1; then
      { pipx reinstall --global "$pkg" || pipx reinstall "$pkg"; } >/dev/null 2>&1
      "$probe" -h >/dev/null 2>&1 || pipx_failed+=("$pkg(pipx-install-failed:offline-or-PyPI-blocked)")
    fi
  done < <("${DEPS_PY[@]}" pipx "$level")
done

# ---- ClamAV signatures --------------------------------------------------------------------
clam_note=""
if command -v freshclam >/dev/null && [[ ${USBF_SKIP_FRESHCLAM:-0} != 1 ]]; then
  echo "[*] updating ClamAV signatures"
  for svc in clamav-freshclam clamav-freshclam.service; do systemctl stop "$svc" >/dev/null 2>&1; done
  # NotifyClamd errors only mean the clamd daemon isn't installed - we use clamscan
  freshclam --stdout 2>&1 | grep -v -e NotifyClamd -e 'clamd.conf' || true
  compgen -G "/var/lib/clamav/*.c[vl]d" >/dev/null || clam_note="clamav-signatures(freshclam-failed:offline?)"
  systemctl start clamav-freshclam >/dev/null 2>&1 || true
fi

# ---- let the examiner capture USB without root (wireshark group; next login) -----------------
if [[ -n ${SUDO_USER:-} && $SUDO_USER != root ]] && getent group wireshark >/dev/null; then
  id -nG "$SUDO_USER" | tr ' ' '\n' | grep -qx wireshark || {
    usermod -aG wireshark "$SUDO_USER" && echo "[*] added $SUDO_USER to group wireshark (log out/in to take effect)"; }
fi

rec="${FAILED[recommended]:-} ${pipx_failed[*]:-} $clam_note"
[[ -n ${rec// } ]] && echo "WARN: recommended items NOT installed (reduced coverage): $(echo $rec)"
if [[ -n ${FAILED[required]:-} || -n ${FAILED[recommended]:-} ]]; then
  echo "---- $PM errors (with context; full log: $PM_LOG) ----"
  grep -n -B4 -A2 -iE '(^|[^a-z])(error|errors|failed|unable|conflict|broken|unmet|not found)([^a-z]|$)' "$PM_LOG" \
    | grep -v '^\s*$' | tail -60
  echo "---- $PM output (last 15 lines) ----"
  grep -v '^\s*$' "$PM_LOG" | tail -15
  echo "----"
else
  rm -f "$PM_LOG"
fi
if [[ -n ${FAILED[required]:-} ]]; then
  echo "ERROR: required packages could not be installed with $PM: ${FAILED[required]}" >&2
  [[ $PM == apt ]] && echo "       on a rolling distro (Kali) an out-of-date system is the usual cause: sudo apt-get full-upgrade, then re-run" >&2
  echo "       see docs/DEPENDENCIES.md for what each one is for" >&2
  exit 1
fi
echo "[+] dependencies installed"
exit 0
