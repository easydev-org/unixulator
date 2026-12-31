#!/usr/bin/env bash
# easyos QEMU final matrix (P1.6) — runs the 24-desktop matrix inside easyos
# (this is the *final integration* step; day-to-day ABI checks run on the Linux
# host via tests/run_all.sh).  Reuses the existing zone runner scripts from
# tmp/desks (tools copied into this repo: tools/, tests/guest/).  SKIPs cleanly when the runners are absent.
#
# Usage: bash tests/easyos_qemu/matrix.sh [desktop ...]
set -u
HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"
DESKS_DIR="${DESKS_DIR:-$HOME/tmp/desks}"
X11="xfce i3 mate lxqt flashback cinnamon qtile enlightenment"
WL="sway labwc wayfire mangowm lxqt-wayland budgie phosh qtile-wayland xfce-wayland plasma plasma-bigscreen plasma-mobile"
EXTRA="cinnamon-wayland gnome deepin hyprland"

if [ ! -f "$DESKS_DIR/run_desk.sh" ] || [ ! -f "$DESKS_DIR/run_wl.sh" ]; then
  echo "SKIP (runners not present in $DESKS_DIR)"
  exit 0
fi
if [ ! -f "$HOME/src/easy-os-kernel/build/kernel.elf" ]; then
  echo "SKIP (easyos kernel image not built)"
  exit 0
fi
if [ "$#" -gt 0 ]; then X11=""; WL=""; EXTRA="$*"; fi
cd "$DESKS_DIR"
pass=0; fail=0
for d in $X11; do
  bash run_desk.sh "$d" "$d" 220 >/dev/null 2>&1
  r="$(tr -d '\000' < "run-$d/serial.log" 2>/dev/null | grep -a -o -E 'DESK_DESKTOP_OK|DESK_DESKTOP_FAIL' | tail -1)"
  printf '%-18s %s\n' "$d" "${r:-NO_RESULT}"
  [ "$r" = DESK_DESKTOP_OK ] && pass=$((pass+1)) || fail=$((fail+1))
done
for d in $WL $EXTRA; do
  bash run_wl.sh "$d" "$d" 160 >/dev/null 2>&1
  r="$(tr -d '\000' < "run-$d/serial.log" 2>/dev/null | grep -a -o -E 'XLAUNCH_KEEP_READY|XLAUNCH_COMP_EXITED|XLAUNCH_KEEP_CLIENT_EXIT' | tail -1)"
  printf '%-18s %s\n' "$d" "${r:-NO_RESULT}"
  [ "$r" = XLAUNCH_KEEP_READY ] && pass=$((pass+1)) || fail=$((fail+1))
done
echo "summary: $pass passed, $fail failed"
[ "$fail" -eq 0 ] && echo "EASYOS_MATRIX_PASS" || echo "EASYOS_MATRIX_FAIL ($fail)"
exit 0
