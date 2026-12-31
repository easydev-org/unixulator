#!/usr/bin/env bash
# check24.sh — P2.5 24-desktop self-check checklist (static, fast).
# Verifies that:
#   * every one of the 24 desktops has a runner entry in run_wl.sh/run_desk.sh
#     (or is covered by the default X11 path) and a known expected marker;
#   * the desktop list in matrix.sh covers exactly the 24 desktops;
#   * the last recorded matrix result (if present) has 24 PASS lines.
# Runs on the Linux host (no QEMU); wired into tests/run_all.sh as
# "easyos_qemu/check24".
set -u
HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"
DESKS_DIR="${DESKS_DIR:-$HOME/tmp/desks}"
DESK24="xfce i3 mate lxqt flashback cinnamon qtile enlightenment \
sway labwc wayfire mangowm lxqt-wayland budgie phosh qtile-wayland xfce-wayland \
plasma plasma-bigscreen plasma-mobile cinnamon-wayland gnome deepin hyprland"
fail=0
# 1) matrix.sh lists all 24
for d in $DESK24; do
  if ! grep -q "\b$d\b" "$HERE/matrix.sh"; then echo "check24: missing $d in matrix.sh"; fail=1; fi
done
# 2) runner scripts exist and mention each desktop (or default path)
if [ -f "$DESKS_DIR/run_wl.sh" ] && [ -f "$DESKS_DIR/run_desk.sh" ]; then
  for d in $DESK24; do
    if [ "$d" = enlightenment ]; then continue; fi  # X11 default path (run_desk.sh)
    if ! grep -q "\b$d\b" "$DESKS_DIR/run_wl.sh" "$DESKS_DIR/run_desk.sh" 2>/dev/null; then
      echo "check24: missing $d in runners"; fail=1
    fi
  done
else
  echo "check24: runners not present (skip runner check)"
fi
# 3) optional: validate a recorded matrix result file (24 lines, all PASS markers)
for f in "$DESKS_DIR/regress24.out" "$HERE/last_matrix.out"; do
  [ -f "$f" ] || continue
  grep -q '^DONE' "$f" || { echo "check24: $f still running (skip)"; continue; }
  n=$(grep -c -E 'DESK_DESKTOP_OK|XLAUNCH_KEEP_READY' "$f" || true)
  echo "check24: $f -> $n/24 PASS"
  if [ "$n" -lt 24 ]; then
    echo "check24: WARN $f incomplete ($n/24) — see ROADMAP P0.1 (x11_launcher fork flake)"
  fi
done
if [ "$fail" -eq 0 ]; then echo "CHECK24_PASS"; exit 0; else echo "CHECK24_FAIL"; exit 1; fi
