#!/usr/bin/env bash
# usb-forensics one-line deployment.
#
# From a checkout (works whether or not the file is executable):
#   git clone https://github.com/JimGat/usb-forensics usb-forensics && sudo bash usb-forensics/install.sh
#
# Straight from GitHub (pin a tag you have reviewed - same tag in the URL and --ref!):
#   curl -fsSL https://raw.githubusercontent.com/JimGat/usb-forensics/v1.0.0/install.sh | sudo bash -s -- --ref v1.0.0
#
# Options:
#   --repo URL       git URL to clone when not run from a checkout
#                    (default https://github.com/JimGat/usb-forensics.git; env USBF_REPO)
#   --ref REF        tag/branch/commit to deploy (default: current checkout / default branch)
#   --prefix DIR     install location (default /opt/usb-forensics)
#   --bindir DIR     wrapper location (default /usr/local/bin)
#   --no-deps        don't install dependencies (they are still verified)
#   --no-host-checks skip kernel/USB capability checks (analysis-only workstation, CI container)
#   --no-test        don't run the offline self-test
#   --force          continue even if REQUIRED dependencies are missing
#   --lockdown       enable USB quarantine immediately after install
#   --uninstall      remove wrappers and install dir (cases/ is kept unless --purge)
#   --purge          with --uninstall: also delete cases/ (evidence!)
#   -h, --help       this help
#
# Behind a proxy: sudo strips http_proxy - use "sudo -E bash install.sh".
# Every run is logged (root: /var/log/usb-forensics/, otherwise $TMPDIR).

# ---- must be bash (users often run "sh install.sh") --------------------------
if [ -z "${BASH_VERSION:-}" ]; then
  if [ -f "$0" ]; then exec bash "$0" "$@"; fi
  echo "usb-forensics installer: run with bash, e.g. curl ... | sudo bash -s -- ..." >&2; exit 2
fi
if ((BASH_VERSINFO[0] < 4)); then echo "bash >= 4 required" >&2; exit 2; fi

set -Eeuo pipefail
umask 022
# sudo's secure_path (or a minimal PATH from cron/ssh) may lack sbin or /usr/local/bin
export PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin${PATH:+:$PATH}"
SAFE_PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
MARKER=".usbf-install"

PREFIX=/opt/usb-forensics
BINDIR=/usr/local/bin
REPO="${USBF_REPO:-https://github.com/JimGat/usb-forensics.git}"
REF=""
DEPS=1 TEST=1 LOCKDOWN=0 UNINSTALL=0 PURGE=0 FORCE=0 HOSTCHK=1 PM=""
TOOLS=(lockdown:usb_lockdown.sh triage:usb_triage.py pcap:usb_pcap_analyze.py image:analyze_image.py
       bot-imager:usb_bot_imager.py doctor:check_deps.sh selftest:../tests/run_tests.sh)
REQUIRED_FILES=(bin/usb_triage.py bin/usb_bot_imager.py bin/usb_pcap_analyze.py bin/analyze_image.py
                bin/scsi_checks.py bin/usb_lockdown.sh bin/check_deps.sh install_deps.sh
                data/kernel_vulns.json data/suspicious_usb_ids.json tests/run_tests.sh docs/SOP.md)

if [[ -t 1 ]]; then G=$'\033[1;32m' Y=$'\033[1;33m' R=$'\033[1;31m' N=$'\033[0m'; else G="" Y="" R="" N=""; fi
say()  { printf '%s[usbf]%s %s\n' "$G" "$N" "$*"; }
warn() { printf '%s[usbf] WARNING:%s %s\n' "$Y" "$N" "$*" >&2; WARNINGS+=("$*"); }
die()  { trap - ERR; printf '%s[usbf] ERROR:%s %s\n' "$R" "$N" "$*" >&2; [[ -n ${LOG:-} ]] && printf '[usbf] full log: %s\n' "$LOG" >&2; exit 1; }
WARNINGS=()
brand_banner() {
  [[ -t 1 && -t 2 ]] || return 0
  local arg source_dir="" source_file="${BASH_SOURCE[0]:-}"
  for arg in "$@"; do
    case "$arg" in --quiet|-q|--json|--json=*|--events-json|-y|--yes) return 0 ;; esac
  done
  # A piped installer has no source tree: never execute a helper from its cwd.
  if [[ -n $source_file && $source_file == "$0" && -f $source_file ]]; then
    source_dir="$(cd -- "$(dirname -- "$source_file")" && pwd)"
  fi
  if [[ -n $source_dir ]] && command -v python3 >/dev/null && [[ -f $source_dir/bin/branding.py ]]; then
    python3 "$source_dir/bin/branding.py" "$@" || true
  else
    printf '%s\n' 'PINZERO LABS' 'usb-forensics' 'https://pinzerolabs.com' >&2
  fi
}
usage() { brand_banner "$@"; sed -n '2,27p' "${BASH_SOURCE[0]}" 2>/dev/null | sed 's/^# \{0,1\}//'; }

# Render against original descriptors, before tee makes stdout non-interactive.
[[ " $* " == *" --help "* || " $* " == *" -h "* ]] || brand_banner "$@"

# ---- arguments -------------------------------------------------------------
need_arg() { [[ $# -ge 2 && -n $2 && $2 != --* ]] || { echo "option $1 needs a value" >&2; exit 2; }; }
while [[ $# -gt 0 ]]; do
  case "$1" in
    --repo)   need_arg "$@"; REPO="$2"; shift 2 ;;
    --ref)    need_arg "$@"; REF="$2"; shift 2 ;;
    --prefix) need_arg "$@"; PREFIX="$2"; shift 2 ;;
    --bindir) need_arg "$@"; BINDIR="$2"; shift 2 ;;
    --repo=*|--ref=*|--prefix=*|--bindir=*)
      k="${1%%=*}"; v="${1#*=}"; [[ -n $v ]] || { echo "option $k needs a value" >&2; exit 2; }
      set -- "$k" "$v" "${@:2}"; continue ;;
    --no-deps) DEPS=0; shift ;;
    --no-test) TEST=0; shift ;;
    --no-host-checks) HOSTCHK=0; shift ;;
    --force) FORCE=1; shift ;;
    --lockdown) LOCKDOWN=1; shift ;;
    --uninstall) UNINSTALL=1; shift ;;
    --purge) PURGE=1; shift ;;
    -h|--help) usage "$@"; exit 0 ;;
    *) echo "unknown option: $1 (see --help)" >&2; exit 2 ;;
  esac
done
[[ $PURGE == 1 && $UNINSTALL == 0 ]] && { echo "--purge only makes sense with --uninstall" >&2; exit 2; }

# normalize + sanity-check paths (a bad --prefix must never lead to rm -rf of a system dir)
for v in PREFIX BINDIR; do
  p="${!v}"
  [[ $p == /* ]] || p="$PWD/$p"
  [[ $p != *$'\n'* && $p != *"'"* ]] || { echo "$v contains unsupported characters" >&2; exit 2; }
  p="$(realpath -m -- "$p")"
  printf -v "$v" '%s' "$p"
done
case "$PREFIX" in
  /|/bin|/boot|/dev|/etc|/home|/lib|/lib64|/opt|/proc|/root|/run|/sbin|/srv|/sys|/tmp|/usr|/usr/*bin|/usr/lib*|/usr/local|/usr/share|/var|/var/*|/media|/mnt)
    echo "refusing --prefix $PREFIX (must be a dedicated directory such as /opt/usb-forensics)" >&2; exit 2 ;;
esac
[[ $PREFIX == /home/* && $(dirname "$PREFIX") == /home ]] && { echo "refusing --prefix $PREFIX (a home directory)" >&2; exit 2; }

# ---- privileges --------------------------------------------------------------
[[ $UNINSTALL == 1 ]] && DEPS=0
need_root=0
[[ $DEPS == 1 ]] && need_root=1
for d in "$PREFIX" "$BINDIR"; do
  e="$d"; while [[ ! -e $e ]]; do e="$(dirname "$e")"; done
  [[ -w $e ]] || need_root=1
done
if [[ $need_root == 1 && $EUID -ne 0 ]]; then
  die "root needed (dependencies or system paths). Run: sudo bash $(realpath -- "${BASH_SOURCE[0]:-install.sh}" 2>/dev/null || echo install.sh) $*
       or use --no-deps with --prefix/--bindir you own"
fi
INVOKER="${SUDO_USER:-}"; [[ $INVOKER == root ]] && INVOKER=""

# ---- logging -----------------------------------------------------------------
if [[ $EUID -eq 0 ]]; then
  install -d -m 700 /var/log/usb-forensics
  LOG="/var/log/usb-forensics/install-$(date -u +%Y%m%dT%H%M%SZ).log"
else
  LOG="$(mktemp "${TMPDIR:-/tmp}/usbf-install.XXXXXX.log")"
fi
: > "$LOG"; chmod 600 "$LOG"
exec > >(tee -a "$LOG") 2>&1
say "usb-forensics installer - $(date -u '+%F %T UTC') - log: $LOG"

CLEANUP=()
cleanup() {
  local rc=$? p
  for p in "${CLEANUP[@]}"; do if [[ -n $p && -e $p ]]; then rm -rf -- "$p"; fi; done
  return $rc
}
on_err() {
  local rc=$? line=$1 cmd=$2
  printf '%s[usbf] ERROR:%s command failed (exit %s) at install.sh line %s: %s\n' "$R" "$N" "$rc" "$line" "$cmd" >&2
  printf '[usbf] nothing was half-installed: the previous install (if any) is unchanged unless "deployed" was printed.\n' >&2
  printf '[usbf] full log: %s\n' "$LOG" >&2
}
trap 'on_err $LINENO "$BASH_COMMAND"' ERR
trap cleanup EXIT

# (second pattern: wrappers written by older versions of this installer, which had no marker line)
# Old format: "exec [python3|bash] [']/path/(bin|tests)/<our script>['] "$@"" (interpreter optional).
is_our_wrapper() {
  [[ -f $1 ]] && grep -qE "usb-forensics wrapper|^exec ((python3|bash) )?'?/[^ ]*/(bin|tests)/(usb_lockdown\.sh|usb_triage\.py|usb_pcap_analyze\.py|analyze_image\.py|usb_bot_imager\.py|check_deps\.sh|run_tests\.sh)'? \"\\\$@\"$" "$1" 2>/dev/null
}
is_our_install() { [[ -f $1/$MARKER || -f $1/bin/usb_triage.py ]]; }

# ---- uninstall -----------------------------------------------------------------
if [[ $UNINSTALL == 1 ]]; then
  for t in "${TOOLS[@]}"; do
    f="$BINDIR/usbf-${t%%:*}"
    is_our_wrapper "$f" && rm -f -- "$f"
    # sudo links (see install): only symlinks that point at our wrappers are removed
    for d in /usr/local/sbin /usr/local/bin /usr/sbin /usr/bin; do
      l="$d/usbf-${t%%:*}"
      if [[ -L $l && $(readlink -- "$l") == "$BINDIR/usbf-"* ]]; then rm -f -- "$l"; fi
    done
  done
  if [[ -d $PREFIX ]]; then
    is_our_install "$PREFIX" || die "$PREFIX does not look like a usb-forensics install - not deleting anything"
    if [[ $PURGE == 1 ]]; then
      if [[ -d $PREFIX/cases ]] && [[ -n $(ls -A "$PREFIX/cases" 2>/dev/null) ]]; then
        warn "--purge: deleting case data in $PREFIX/cases"
      fi
      rm -rf -- "$PREFIX"
    else
      find "$PREFIX" -mindepth 1 -maxdepth 1 ! -name cases -exec rm -rf -- {} +
      rmdir -- "$PREFIX" 2>/dev/null || true
    fi
  fi
  say "uninstalled (cases kept: $([[ $PURGE == 1 ]] && echo no || echo "yes, $PREFIX/cases"))"
  exit 0
fi

# ---- preflight -------------------------------------------------------------------
if [[ $DEPS == 1 ]]; then
  PM=""
  for c in apt-get dnf pacman zypper; do command -v "$c" >/dev/null && { PM="$c"; break; }; done
  [[ -n $PM ]] || die "no supported package manager (apt-get, dnf, pacman, zypper). Install the packages in docs/DEPENDENCIES.md yourself, then re-run with --no-deps"
  [[ $PM == apt-get ]] || say "package manager $PM: supported, but only CI-tested (apt/Debian-family is the primary platform)"
fi
BASIC=(tar find sed grep awk df mktemp realpath install sha256sum)
missing_basic=(); for c in "${BASIC[@]}"; do command -v "$c" >/dev/null || missing_basic+=("$c"); done
if ((${#missing_basic[@]})); then
  # minimal images (e.g. openSUSE containers) can lack findutils/gawk: install them before anything else
  [[ $DEPS == 1 ]] || die "basic tools missing: ${missing_basic[*]} (install coreutils, findutils, tar, sed, grep, gawk)"
  # install ONLY the packages for the missing tools: asking for e.g. gawk where busybox-gawk is
  # installed makes zypper refuse the whole transaction (and we never remove packages silently)
  declare -A TOOL_PKG=([tar]=tar [find]=findutils [sed]=sed [grep]=grep [awk]=gawk [df]=coreutils
                       [mktemp]=coreutils [realpath]=coreutils [install]=coreutils [sha256sum]=coreutils)
  need_pkgs=(); for c in "${missing_basic[@]}"; do need_pkgs+=("${TOOL_PKG[$c]}"); done
  mapfile -t need_pkgs < <(printf '%s\n' "${need_pkgs[@]}" | sort -u)
  say "installing basic tools first: ${missing_basic[*]} (packages: ${need_pkgs[*]})"
  case "$PM" in
    apt-get) apt-get -o DPkg::Lock::Timeout=600 install -y -qq "${need_pkgs[@]}" ;;
    dnf)     dnf -y -q install "${need_pkgs[@]}" ;;
    pacman)  pacman -S --noconfirm --needed "${need_pkgs[@]}" ;;
    zypper)  zypper --non-interactive --gpg-auto-import-keys refresh &&
             zypper --non-interactive install --auto-agree-with-licenses "${need_pkgs[@]}" ;;
  esac 2>&1 | tail -20 || true
  for c in "${BASIC[@]}"; do command -v "$c" >/dev/null || die "basic tool '$c' still missing after install attempt"; done
fi
parent="$(dirname "$PREFIX")"; e="$parent"; while [[ ! -e $e ]]; do e="$(dirname "$e")"; done
avail_kb="$(df -Pk "$e" | awk 'NR==2{print $4}')"
[[ ${avail_kb:-0} -gt 51200 ]] || die "less than 50 MB free on $e"
[[ $(df -Pk "$e" | awk 'NR==2{print $4}') -gt 10485760 ]] || warn "less than 10 GB free on $e: device images go to $PREFIX/cases - point --out elsewhere for large devices"

# ---- locate source -----------------------------------------------------------------
SRC=""
self="${BASH_SOURCE[0]:-}"
if [[ -n $self && -f $self ]]; then
  here="$(cd -- "$(dirname -- "$self")" && pwd -P)"
  [[ -f $here/bin/usb_triage.py ]] && SRC="$here"
fi
if [[ -n $SRC ]]; then
  say "installing from checkout $SRC"
  if [[ -n $REF ]]; then
    [[ -d $SRC/.git ]] || die "--ref given but $SRC is not a git checkout"
    command -v git >/dev/null || die "--ref needs git"
    git -C "$SRC" rev-parse --verify -q "$REF^{commit}" >/dev/null || die "ref '$REF' not found in $SRC (git fetch --tags?)"
  fi
  # installing a checkout onto itself (or into it) would destroy the source
  case "$PREFIX/" in "$SRC/"*) die "--prefix $PREFIX is inside the source checkout $SRC";; esac
  case "$SRC/" in "$PREFIX/"*) die "source checkout $SRC is inside --prefix $PREFIX; clone it elsewhere";; esac
else
  [[ -n $REPO ]] || die "not run from a checkout: pass --repo <git URL> (or set USBF_REPO)"
  if ! command -v git >/dev/null; then
    [[ $DEPS == 1 ]] || die "git is required to clone $REPO"
    say "installing git"
    case "$PM" in
      apt-get) apt-get -o DPkg::Lock::Timeout=600 install -y -qq git ;;
      dnf)     dnf -y -q install git ;;
      pacman)  pacman -S --noconfirm --needed git ;;
      zypper)  zypper --non-interactive install --auto-agree-with-licenses git ;;
    esac >/dev/null 2>&1 || die "could not install git"
  fi
  TMPSRC="$(mktemp -d)"; CLEANUP+=("$TMPSRC")
  say "cloning $REPO ${REF:+(ref $REF)}"
  GIT_TERMINAL_PROMPT=0 git clone -q -- "$REPO" "$TMPSRC/src" || die "git clone failed (URL, network, proxy? try sudo -E)"
  if [[ -n $REF ]]; then
    git -C "$TMPSRC/src" -c advice.detachedHead=false checkout -q "$REF" || die "ref '$REF' not found in $REPO"
  fi
  SRC="$TMPSRC/src"; REF=""
fi
for f in "${REQUIRED_FILES[@]}"; do [[ -f $SRC/$f ]] || die "source is incomplete: $f missing in $SRC"; done
# refuse early (before touching anything) if a wrapper name is taken by someone else's file
for t in "${TOOLS[@]}"; do
  f="$BINDIR/usbf-${t%%:*}"
  if [[ -e $f || -L $f ]] && ! is_our_wrapper "$f"; then
    die "$f exists and was not created by this installer - not overwriting (remove it or use --bindir)"
  fi
done

# ---- dependencies ---------------------------------------------------------------------
if [[ $DEPS == 1 ]]; then
  say "installing dependencies ($PM) - this can take a few minutes"
  if ! DEBIAN_FRONTEND=noninteractive bash "$SRC/install_deps.sh"; then
    [[ $FORCE == 1 ]] || die "dependency installation failed (see above). Fix it and re-run, or use --force"
    warn "dependency installation failed - continuing because of --force"
  fi
fi
command -v python3 >/dev/null || die "python3 is required (install it with your package manager)"
python3 -c 'import sys; sys.exit(sys.version_info < (3, 8))' || die "Python >= 3.8 required, found $(python3 -V 2>&1)"

# ---- stage + validate -------------------------------------------------------------------
install -d -m 755 "$parent"
STAGE="$(mktemp -d "$parent/.usbf-stage.XXXXXX")"; CLEANUP+=("$STAGE")
say "staging files"
if [[ -n $REF ]]; then
  git -C "$SRC" archive --format=tar "$REF" | tar -x -C "$STAGE"
else
  tar -C "$SRC" --exclude=./cases --exclude=./tests/out --exclude=./tests/tmp --exclude=./.git \
      --exclude='__pycache__' --exclude='*.pyc' --exclude='*.dd' --exclude='*.img' --exclude='*.pcap*' \
      -cf - . | tar -x --no-same-owner -C "$STAGE"
fi
for f in "${REQUIRED_FILES[@]}"; do [[ -f $STAGE/$f ]] || die "staged copy incomplete: $f"; done
# syntax-check everything before it can replace a working install
for f in "$STAGE"/bin/*.sh "$STAGE"/tests/*.sh "$STAGE"/install*.sh; do
  bash -n "$f" || die "shell syntax error in ${f#$STAGE/}"
done
python3 - "$STAGE" <<'PY' || die "Python syntax/JSON error in staged files (see above)"
import ast, json, pathlib, sys
root = pathlib.Path(sys.argv[1]); bad = 0
for f in sorted(list(root.glob("bin/*.py")) + list(root.glob("tests/*.py"))):
    try: ast.parse(f.read_bytes(), str(f))
    except SyntaxError as e: print(f"  syntax error: {e}"); bad = 1
for f in root.glob("data/*.json"):
    try: json.loads(f.read_text())
    except ValueError as e: print(f"  bad JSON {f.name}: {e}"); bad = 1
sys.exit(bad)
PY
# version + marker + manifest
ver=""
if [[ -d $SRC/.git ]] && command -v git >/dev/null; then
  ver="$(git -C "$SRC" describe --always --dirty --tags ${REF:+"$REF"} 2>/dev/null || true)"
fi
printf '%s\n' "${ver:-unversioned-$(date -u +%Y%m%d)}" > "$STAGE/VERSION"
printf 'installed=%s\nsource=%s\nref=%s\n' "$(date -u +%FT%TZ)" "${REPO:-$SRC}" "${REF:-}" > "$STAGE/$MARKER"
(cd "$STAGE" && find . -type f ! -name MANIFEST.sha256 ! -path './cases/*' -print0 | sort -z | xargs -0 sha256sum > MANIFEST.sha256)
# permissions: independent of the checkout's modes (git clone / zip downloads lose exec bits)
find "$STAGE" -type d -exec chmod 755 {} +
find "$STAGE" -type f -exec chmod 644 {} +
find "$STAGE/bin" "$STAGE/tests" -type f \( -name '*.py' -o -name '*.sh' \) -exec chmod 755 {} +
chmod 755 "$STAGE"/install.sh "$STAGE"/install_deps.sh
[[ $EUID -eq 0 ]] && chown -R root:root "$STAGE"

# ---- atomic swap (cases/ is moved, never copied or deleted) ------------------------------
say "deploying to $PREFIX"
if [[ -e $PREFIX ]]; then
  [[ -d $PREFIX ]] || die "$PREFIX exists and is not a directory"
  if [[ -n $(ls -A "$PREFIX" 2>/dev/null) ]] && ! is_our_install "$PREFIX"; then
    die "$PREFIX exists, is not empty and is not a usb-forensics install - choose another --prefix"
  fi
  OLD="$parent/.usbf-old.$$"
  mv -- "$PREFIX" "$OLD"
  if [[ -d $OLD/cases ]]; then
    if ! mv -- "$OLD/cases" "$STAGE/cases"; then mv -- "$OLD" "$PREFIX"; die "could not carry over cases/ - previous install restored"; fi
  fi
  if ! mv -- "$STAGE" "$PREFIX"; then
    [[ -d $STAGE/cases ]] && mv -- "$STAGE/cases" "$OLD/cases"
    mv -- "$OLD" "$PREFIX"; die "could not move new version into place - previous install restored"
  fi
  rm -rf -- "$OLD"
else
  mv -- "$STAGE" "$PREFIX"
fi
install -d -m 700 "$PREFIX/cases"
[[ $EUID -eq 0 && -n $INVOKER ]] && chown "$INVOKER": "$PREFIX/cases" 2>/dev/null || true
say "deployed $(cat "$PREFIX/VERSION")"

# ---- wrappers ---------------------------------------------------------------------------------
sq() { printf "'%s'" "${1//\'/\'\\\'\'}"; }
install -d -m 755 "$BINDIR"
names=()
for t in "${TOOLS[@]}"; do
  name="usbf-${t%%:*}" file="$PREFIX/bin/${t#*:}"; file="$(realpath -m -- "$file")"
  case "$file" in *.py) run="python3 $(sq "$file")" ;; *) run="bash $(sq "$file")" ;; esac
  tmpw="$(mktemp "$BINDIR/.$name.XXXXXX")"; CLEANUP+=("$tmpw")
  printf '#!/bin/sh\n# usb-forensics wrapper (managed by install.sh; removed by --uninstall)\nPATH=%s:"$PATH"; export PATH\nexec %s "$@"\n' \
    "$SAFE_PATH" "$run" > "$tmpw"
  chmod 755 "$tmpw"; mv -f -- "$tmpw" "$BINDIR/$name"
  names+=("$name")
done
say "commands: ${names[*]}"

# Will "sudo usbf-..." find the commands? (sudo replaces PATH with secure_path)
if [[ $EUID -eq 0 ]] && command -v sudo >/dev/null; then
  sudo_path="$(sudo -n env 2>/dev/null | sed -n 's/^PATH=//p' || true)"
  if [[ -n $sudo_path && ":$sudo_path:" != *":$BINDIR:"* ]]; then
    # Link (never copy) the wrappers into a directory sudo searches. Prefer /usr/local; fall back
    # to /usr/sbin or /usr/bin when secure_path was trimmed. Sudoers is deliberately NOT edited:
    # that would change PATH for every sudo command on a host someone hardened on purpose.
    link_dir=""
    IFS=: read -ra sp <<<"$sudo_path"
    for want in /usr/local/sbin /usr/local/bin /usr/sbin /usr/bin; do
      for d in "${sp[@]}"; do [[ $d == "$want" && -d $d ]] && { link_dir="$d"; break 2; }; done
    done
    if [[ -n $link_dir ]]; then
      skipped=()
      for n in "${names[@]}"; do
        l="$link_dir/$n"
        if [[ -e $l || -L $l ]] && ! [[ -L $l && $(readlink -- "$l") == "$BINDIR/"* ]]; then
          skipped+=("$n"); continue      # a real file we didn't create: leave it alone
        fi
        ln -sfn -- "$BINDIR/$n" "$l"
      done
      if ((${#skipped[@]})); then
        warn "sudo's PATH lacks $BINDIR and $link_dir already has unrelated: ${skipped[*]} - use 'sudo $BINDIR/<cmd>'"
      fi
      if sudo -n sh -c 'command -v usbf-triage' >/dev/null 2>&1; then
        say "sudo's secure_path lacks $BINDIR - linked commands into $link_dir; 'sudo usbf-...' verified"
      else
        warn "linked commands into $link_dir but 'sudo usbf-triage' still not found - use 'sudo $BINDIR/usbf-triage ...'"
      fi
    else
      warn "sudo's secure_path ($sudo_path) has no standard bin dir: use 'sudo $BINDIR/usbf-triage ...' or add $BINDIR to secure_path (visudo)"
    fi
  fi
fi
if [[ -n $INVOKER ]]; then
  user_path="$(runuser -u "$INVOKER" -- bash -lc 'echo $PATH' 2>/dev/null || true)"
  [[ -z $user_path || ":$user_path:" == *":$BINDIR:"* ]] || warn "$BINDIR is not on $INVOKER's PATH - add it to ~/.profile or call $BINDIR/usbf-..."
fi

# ---- verify dependencies + host capabilities (incl. kernel CVE exposure) -------------------
say "verifying dependencies and host capabilities"
DOC_ARGS=(); [[ $HOSTCHK == 0 ]] && DOC_ARGS=(--no-host)
if ! bash "$PREFIX/bin/check_deps.sh" "${DOC_ARGS[@]}"; then
  [[ $FORCE == 1 ]] || die "required dependencies missing (see above). Re-run without --no-deps, install them, or use --force"
  warn "required dependencies missing - continuing because of --force"
fi
if ! bash "$PREFIX/bin/check_deps.sh" "${DOC_ARGS[@]}" --strict --quiet >/dev/null 2>&1; then
  warn "some RECOMMENDED tools are missing (reduced coverage) - see the list above"
fi

# ---- self-test (as the invoking user when possible: proves non-root use works) ----------------
if [[ $TEST == 1 ]]; then
  say "running offline self-test${INVOKER:+ as $INVOKER}"
  TLOG="$(mktemp "${TMPDIR:-/tmp}/usbf-selftest.XXXXXX.log")"; chmod 644 "$TLOG"
  runner=(bash "$PREFIX/tests/run_tests.sh")
  [[ -n $INVOKER ]] && command -v runuser >/dev/null && runner=(runuser -u "$INVOKER" -- "${runner[@]}")
  command -v timeout >/dev/null && runner=(timeout 900 "${runner[@]}")
  set +e; (cd / && "${runner[@]}") >"$TLOG" 2>&1; rc=$?; set -e
  cat "$TLOG" >> "$LOG"
  if [[ $rc -ne 0 ]]; then
    tail -25 "$TLOG"
    [[ $rc -eq 124 ]] && die "self-test timed out (log: $TLOG)"
    die "self-test FAILED (log: $TLOG). The tools are installed; fix the failure before using them on evidence."
  fi
  if grep -q "SKIP" "$TLOG"; then
    warn "self-test passed, but some sections were SKIPPED: $(grep SKIP "$TLOG" | tr -s ' ')"
  else
    say "self-test PASSED ($(grep -c 'PASS:' "$TLOG") checks, all sections ran)"
  fi
  rm -f -- "$TLOG"
fi

if [[ $LOCKDOWN == 1 ]]; then bash "$PREFIX/bin/usb_lockdown.sh" enable; fi

trap - ERR
echo
if ((${#WARNINGS[@]})); then
  printf '%s[usbf] Installed with %d warning(s):%s\n' "$Y" "${#WARNINGS[@]}" "$N"
  printf '  - %s\n' "${WARNINGS[@]}"
else
  printf '%s[usbf] Installed cleanly.%s\n' "$G" "$N"
fi
cat <<EOF
[usbf] Version $(cat "$PREFIX/VERSION") in $PREFIX   (log: $LOG)
Next:
  usbf-doctor                                # re-check dependencies any time
  sudo usbf-lockdown enable
  lsusb -t                                   # pick an empty bus for the suspect
  sudo usbf-triage --case CASE-001 --claimed storage --bus N --image --watch 900
  usbf-image $PREFIX/cases/CASE-001/evidence/<image>.dd
Docs: $PREFIX/docs/SOP.md
EOF
