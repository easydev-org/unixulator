#!/usr/bin/env bash
# distro-dragonfly.sh — run a REAL DragonFly BSD binary (statically-linked bash from the
# dports repo) on base-linux via unixulator. DragonFly static binaries use the BSD
# `__syscall(nr, ...)` indirect gate (syscall 198): the translator re-dispatches a[0] as
# the real syscall with shifted args. Exercises that gate + the DragonFly syscall table.
set -u
HERE="$(cd "$(dirname "$0")" && pwd)"; ROOT="$(cd "$HERE/.." && pwd)"; cd "$ROOT"
LU="$ROOT/target/release/unixulator"
TMP="${TMPDIR:-/tmp}/unixulator-dfly"; mkdir -p "$TMP"
echo "[dfly] building unixulator"; cargo build --release

PKG="$TMP/bash-static.pkg"
if [ ! -s "$PKG" ]; then
    url="https://mirror-master.dragonflybsd.org/dports/dragonfly:6.4:x86:64/LATEST/All/bash-static-5.3.20.pkg"
    ( curl -fsSL "$url" -o "$PKG" || wget -qO "$PKG" "$url" ) 2>/dev/null || true
fi
[ -s "$PKG" ] || { echo "SKIP: cannot fetch DragonFly bash-static (no network)"; exit 0; }
mkdir -p "$TMP/x"; tar xf "$PKG" -C "$TMP/x" 2>/dev/null
BASH="$TMP/x/usr/local/bin/bash"
[ -f "$BASH" ] || { echo "SKIP: DragonFly bash not extracted"; exit 0; }

pass=0; fail=0
chk() { local d="$1" exp="$2"; shift 2
  local out; out=$(timeout 10 "$LU" --translate --guest dragonfly "$BASH" -c "$1" 2>/dev/null | tr -d '\000')
  if printf '%s' "$out" | grep -qF "$exp"; then pass=$((pass+1)); echo "[dfly]   OK   $d"
  else fail=$((fail+1)); echo "[dfly]   FAIL $d: got [$out]"; fi
}
chk "echo"        "DFLY-OK"    'echo DFLY-OK'
chk "arith"       "df=36"      'x=6; echo "df=$((x*x))"'
chk "for-loop"    "<b>"        'for w in a b; do echo "<$w>"; done'
chk "string len"  "5x"         'echo ${#HOME}x'
chk "printf"      "aXYZb"      'printf "a%sb\n" XYZ'
chk "test/["      "GT"         'if [ 3 -gt 2 ]; then echo GT; fi'
echo "[dfly] pass=$pass fail=$fail"
if [ "$fail" -eq 0 ] && [ "$pass" -gt 0 ]; then echo "DISTRO_DRAGONFLY_PASS (real DragonFly static bash on base-linux)"
else echo "DISTRO_DRAGONFLY_FAIL"; exit 1; fi
