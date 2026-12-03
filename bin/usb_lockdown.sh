#!/usr/bin/env bash
# usb_lockdown.sh - Put a Linux analysis host into "USB quarantine" mode.
#
#   enable   - newly attached USB devices are NOT authorized (no driver binds,
#              no HID keystrokes accepted, no network/serial/storage drivers),
#              interfaces of later-authorized devices also default to
#              unauthorized, desktop automount is disabled, new USB block
#              devices are forced read-only, and usbmon is loaded.
#   disable  - restore the saved previous state.
#   status   - show current state.
#
# Devices that are ALREADY attached (your keyboard/mouse) keep working.
# Plug the analysis keyboard in BEFORE enabling, or use SSH.
set -euo pipefail

STATE=/run/usb-forensics.state
UDEV_RULE=/etc/udev/rules.d/99-usb-forensics-ro.rules

die() { echo "ERROR: $*" >&2; exit 1; }
[[ $EUID -eq 0 ]] || die "must run as root (sudo $0 $*)"

buses() { ls -d /sys/bus/usb/devices/usb* 2>/dev/null; }

enable() {
  if [[ ! -f $STATE ]]; then
    : > "$STATE"
    for b in $(buses); do
      echo "$b $(cat "$b/authorized_default") $(cat "$b/interface_authorized_default" 2>/dev/null || echo 1)" >> "$STATE"
    done
    systemctl is-active --quiet udisks2 && echo "udisks2 active" >> "$STATE" || true
  fi

  for b in $(buses); do
    echo 0 > "$b/authorized_default"
    [[ -w $b/interface_authorized_default ]] && echo 0 > "$b/interface_authorized_default"
  done

  # Stop desktop automounting (udisks2 is D-Bus activated, so runtime-mask it)
  systemctl mask --runtime --quiet udisks2.service 2>/dev/null || true
  systemctl stop udisks2.service 2>/dev/null || true

  # Force any new USB block device read-only and hidden from udisks
  cat > "$UDEV_RULE" <<'EOF'
# usb-forensics: force USB block devices read-only, never automount
ACTION=="add|change", SUBSYSTEM=="block", SUBSYSTEMS=="usb", ENV{UDISKS_IGNORE}="1", ENV{UDISKS_AUTO}="0", RUN+="/sbin/blockdev --setro /dev/%k"
EOF
  udevadm control --reload-rules

  modprobe usbmon || echo "WARN: could not load usbmon (USB capture unavailable)"
  echo "[+] USB quarantine ENABLED"
  status
}

disable() {
  if [[ -f $STATE ]]; then
    while read -r b ad iad; do
      [[ $b == udisks2 ]] && continue
      [[ -d $b ]] || continue
      echo "$ad" > "$b/authorized_default" || true
      [[ -w $b/interface_authorized_default ]] && echo "$iad" > "$b/interface_authorized_default" || true
    done < "$STATE"
  else
    for b in $(buses); do echo 1 > "$b/authorized_default"; echo 1 > "$b/interface_authorized_default" 2>/dev/null || true; done
  fi
  rm -f "$UDEV_RULE"; udevadm control --reload-rules
  systemctl unmask --runtime --quiet udisks2.service 2>/dev/null || true
  grep -q '^udisks2 active' "$STATE" 2>/dev/null && systemctl start udisks2.service || true
  rm -f "$STATE"
  echo "[+] USB quarantine DISABLED (previous state restored)"
}

status() {
  printf "%-10s %-20s %-30s\n" BUS authorized_default interface_authorized_default
  for b in $(buses); do
    printf "%-10s %-20s %-30s\n" "$(basename "$b")" "$(cat "$b/authorized_default")" "$(cat "$b/interface_authorized_default" 2>/dev/null || echo n/a)"
  done
  echo "udisks2: $(systemctl is-active udisks2 2>/dev/null || true) / $(systemctl is-enabled udisks2 2>/dev/null || true)"
  echo "ro udev rule: $([[ -f $UDEV_RULE ]] && echo present || echo absent)"
  echo "usbmon: $( (lsmod | grep -q '^usbmon' || [[ -d /sys/kernel/debug/usb/usbmon ]]) && echo available || echo 'not loaded')"
}

case "${1:-status}" in
  enable) enable ;;
  disable) disable ;;
  status) status ;;
  *) die "usage: $0 enable|disable|status" ;;
esac
