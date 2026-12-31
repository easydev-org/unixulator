#!/usr/bin/env bash
# build_guest.sh — compile the guest-side probe programs (tests/guest/*.c)
# into ~/tmp/desks/bin (and optionally sync them into a rootfs tmp/).
# Replaces the ad-hoc gcc commands that used to live in the cube repo.
#
# Usage: tools/build_guest.sh [dest_dir]
set -eu
cd "$(dirname "$0")/.."
OUT="${1:-$HOME/tmp/desks/bin}"
mkdir -p "$OUT"
CFLAGS="-O2"
for c in x11_launcher desk_check desk_launch fb0_probe x11demo xfwm_launch; do
  if [ -f "tests/guest/$c.c" ]; then
    gcc $CFLAGS -o "$OUT/$c" "tests/guest/$c.c" 2>/dev/null || echo "WARN: $c failed (may need extra headers)"
  fi
done
# wlscreencopy / kwin_capture need generated wayland-client protocol headers;
# they are prebuilt in ~/tmp/desks/bin (built with wayland-scanner).
ls -l "$OUT" | head -20
