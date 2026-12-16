#!/usr/bin/env bash
# distro-openbsd.sh — run REAL OpenBSD distribution binaries (static-PIE /bin/cat and the
# ksh shell) on base-linux via unixulator. Exercises: OpenBSD static-PIE self-relocation
# (AT_BASE), OpenBSD entry %rsp=argc_ptr, the OpenBSD-numbered syscall table, struct stat
# conversion, the getlogin/0x31 TLS mmap stub, and shell builtins.
set -u
HERE="$(cd "$(dirname "$0")" && pwd)"; ROOT="$(cd "$HERE/.." && pwd)"; cd "$ROOT"
LU="$ROOT/target/release/unixulator"
TMP="${TMPDIR:-/tmp}/unixulator-obsd"; mkdir -p "$TMP"
echo "[obsd] building unixulator"; cargo build --release
BASE="$TMP/base78.tgz"
if [ ! -s "$BASE" ]; then
    url="https://cdn.openbsd.org/pub/OpenBSD/7.8/amd64/base78.tgz"
    ( curl -fsSL "$url" -o "$BASE" || wget -qO "$BASE" "$url" ) 2>/dev/null || true
fi
[ -s "$BASE" ] || { echo "SKIP: cannot fetch OpenBSD base (no network)"; exit 0; }
RF="$TMP/root"; mkdir -p "$RF"
tar xzf "$BASE" -C "$RF" ./bin/cat ./bin/ksh 2>/dev/null
[ -f "$RF/bin/cat" ] || { echo "SKIP: OpenBSD binaries not extracted"; exit 0; }

pass=0; fail=0
chk() { # desc expect bin args...
  local d="$1" exp="$2"; shift 2
  local out; out=$(timeout 10 "$LU" --translate --guest openbsd "$@" 2>/dev/null | tr -d '\000')
  if printf '%s' "$out" | grep -qF "$exp"; then pass=$((pass+1)); echo "[obsd]   OK   $d"
  else fail=$((fail+1)); echo "[obsd]   FAIL $d: got [$(printf '%s' "$out"|head -1)]"; fi
}
printf 'alpha\nbeta\n' > "$TMP/in.txt"
chk "cat file"          "alpha"        "$RF/bin/cat" "$TMP/in.txt"
chk "ksh echo"          "KSH-OK"       "$RF/bin/ksh" -c 'echo KSH-OK'
chk "ksh vars+arith"    "y=50"         "$RF/bin/ksh" -c 'x=42; echo "y=$((x+8))"'
chk "ksh loop"          "item c"       "$RF/bin/ksh" -c 'for i in a b c; do echo "item $i"; done'
chk "ksh string ops"    "11"           "$RF/bin/ksh" -c 'v="hello world"; echo ${#v}'
echo "[obsd] pass=$pass fail=$fail"
if [ "$fail" -eq 0 ] && [ "$pass" -gt 0 ]; then echo "DISTRO_OPENBSD_PASS (real OpenBSD cat + ksh on base-linux)"
else echo "DISTRO_OPENBSD_FAIL"; exit 1; fi
