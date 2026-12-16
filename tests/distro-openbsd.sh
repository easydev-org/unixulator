#!/usr/bin/env bash
# distro-openbsd.sh — run a REAL OpenBSD distribution binary (/bin/cat) on base-linux
# via unixulator. OpenBSD ships static-PIE (ET_DYN, no PT_INTERP, self-relocating crt);
# this exercises: PIEs self-relocation (AT_BASE), OpenBSD entry %rsp=argc_ptr, an
# OpenBSD-numbered syscall table (open/fstat/read/write/mmap/mprotect/getthrid/issetugid
# /mimmutable/...), struct stat conversion, and the getlogin/0x31 TLS-block mmap stub.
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
tar xzf "$BASE" -C "$RF" ./bin/cat 2>/dev/null
[ -f "$RF/bin/cat" ] || { echo "SKIP: OpenBSD cat not extracted"; exit 0; }

printf 'alpha\nbeta\n' > "$TMP/in.txt"
out=$(timeout 10 "$LU" --translate --guest openbsd "$RF/bin/cat" "$TMP/in.txt" 2>/dev/null | tr -d '\000')
rc=$?
echo "[obsd] cat output: [$out] rc=$rc"
if printf '%s' "$out" | grep -q 'alpha' && printf '%s' "$out" | grep -q 'beta'; then
    echo "DISTRO_OPENBSD_PASS (real OpenBSD /bin/cat on base-linux)"
else
    echo "DISTRO_OPENBSD_FAIL"; exit 1
fi
