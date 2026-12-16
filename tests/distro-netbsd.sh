#!/usr/bin/env bash
# distro-netbsd.sh — run REAL NetBSD binaries from the /rescue multicall binary on
# base-linux via unixulator. The /rescue binary is a fully-static ET_EXEC multicall that
# selects its applet by argv[0] basename (echo/cat/expr/sh/...). This exercises: NetBSD
# entry convention (%rbx = struct ps_strings built on the stack, %rsp = argc_ptr), the
# NetBSD-numbered syscall table, struct stat, and reaching main + running the applet.
set -u
HERE="$(cd "$(dirname "$0")" && pwd)"; ROOT="$(cd "$HERE/.." && pwd)"; cd "$ROOT"
LU="$ROOT/target/release/unixulator"
TMP="${TMPDIR:-/tmp}/unixulator-nbsd"; mkdir -p "$TMP/bin"
echo "[nbsd] building unixulator"; cargo build --release

BASE="$TMP/rescue.tar.xz"
if [ ! -s "$BASE" ]; then
    url="https://cdn.netbsd.org/pub/NetBSD/NetBSD-9.5/amd64/binary/sets/rescue.tar.xz"
    ( curl -fsSL "$url" -o "$BASE" || wget -qO "$BASE" "$url" ) 2>/dev/null || true
fi
[ -s "$BASE" ] || { echo "SKIP: cannot fetch NetBSD rescue set (no network)"; exit 0; }
tar xJf "$BASE" -C "$TMP" 2>/dev/null || { echo "SKIP: rescue extract failed"; exit 0; }
# The rescue set has NO single "rescue" file: every applet name is a hardlink to the
# same multicall binary (it selects by argv[0] basename). Use the applet files directly.
[ -f "$TMP/rescue/echo" ] || { echo "SKIP: rescue applets not found"; exit 0; }

pass=0; fail=0
chk() { # desc expect applet args...
  local d="$1" exp="$2" app="$3"; shift 3
  local out; out=$(timeout 10 "$LU" --translate --guest netbsd "$TMP/rescue/$app" "$@" 2>/dev/null | tr -d '\000')
  if printf '%s' "$out" | grep -qF "$exp"; then pass=$((pass+1)); echo "[nbsd]   OK   $d"
  else fail=$((fail+1)); echo "[nbsd]   FAIL $d: got [$(printf '%s' "$out"|head -1)]"; fi
}
printf 'netbsd-a\nnetbsd-b\n' > "$TMP/in.txt"
chk "echo applet"   "NETBSD-HI"        echo "NETBSD-HI"
chk "cat applet"    "netbsd-a"         cat "$TMP/in.txt"
chk "expr applet"   "13"               expr 6 + 7
chk "sh echo"       "NB-SH-OK"         sh -c 'echo NB-SH-OK'
chk "sh arith"      "val=15"           sh -c 'x=5; echo "val=$((x*3))"'
echo "[nbsd] pass=$pass fail=$fail"
if [ "$fail" -eq 0 ] && [ "$pass" -gt 0 ]; then echo "DISTRO_NETBSD_PASS (real NetBSD rescue: echo/cat/expr/sh on base-linux)"
else echo "DISTRO_NETBSD_FAIL"; exit 1; fi
