#!/usr/bin/env bash
# distro-freebsd-static.sh — prove a REAL FreeBSD binary (linked against FreeBSD's
# own crt1 + libc.a) runs on base-linux via unixulator, by shimming FreeBSD's process
# environment (the translator rewrites the initial-stack auxv from Linux numbering to
# FreeBSD's: AT_HWCAP 16->25 etc., which FreeBSD libc otherwise misreads as
# AT_CANARY -> stack-protector corruption).
#
# It downloads FreeBSD base.txz (cached), extracts crt1.o/crti.o/libc.a/crtn.o, cross-
# compiles a tiny program with zig cc -target x86_64-freebsd, statically links it with
# the real FreeBSD libc.a, and runs it under unixulator --translate --guest freebsd.
# Success = the program prints FB-LIBC-OK.
set -u
HERE="$(cd "$(dirname "$0")" && pwd)"; ROOT="$(cd "$HERE/.." && pwd)"; cd "$ROOT"
LU="$ROOT/target/release/unixulator"
TMP="${TMPDIR:-/tmp}/unixulator-fbstatic"; mkdir -p "$TMP"
echo "[fb] building unixulator"; cargo build --release

ZIG="${ZIG:-/tmp/zig-x86_64-linux-0.17.1/zig}"
command -v "$ZIG" >/dev/null || { echo "SKIP: zig not found (set ZIG=)"; exit 0; }

# FreeBSD base.txz (cached)
BASE="$TMP/base.txz"
if [ ! -f "$BASE" ]; then
    url="https://download.freebsd.org/ftp/releases/amd64/amd64/14.4-RELEASE/base.txz"
    ( curl -fsSL "$url" -o "$BASE" || wget -qO "$BASE" "$url" ) 2>/dev/null || true
fi
[ -s "$BASE" ] || { echo "SKIP: cannot fetch FreeBSD base.txz (no network)"; exit 0; }

FB="$TMP/fb"; mkdir -p "$FB"
for f in usr/lib/crt1.o usr/lib/crti.o usr/lib/crtn.o usr/lib/libc.a usr/lib/libc_nonshared.a; do
    [ -f "$FB/$f" ] || tar xf "$BASE" -C "$FB" "./$f" 2>/dev/null
done
[ -f "$FB/usr/lib/libc.a" ] && [ -f "$FB/usr/lib/crt1.o" ] || { echo "SKIP: FreeBSD libs not extracted"; exit 0; }

cat > "$TMP/p.c" <<'EOF'
extern long write(int,const void*,unsigned long);
int main(void){ const char*m="FB-LIBC-OK\n"; long n=0;while(m[n])n++; write(1,m,n); return 0; }
EOF
"$ZIG" cc -target x86_64-freebsd -fno-sanitize=all -c -o "$TMP/p.o" "$TMP/p.c" 2>/dev/null || { echo "SKIP: zig freebsd compile failed"; exit 0; }
ld -static -o "$TMP/fbstatic" "$FB/usr/lib/crt1.o" "$FB/usr/lib/crti.o" "$TMP/p.o" \
   "$FB/usr/lib/libc.a" "$FB/usr/lib/libc_nonshared.a" "$FB/usr/lib/crtn.o" \
   -L "$FB/usr/lib" 2>/dev/null || { echo "SKIP: FreeBSD static link failed"; exit 0; }

out=$(timeout 10 "$LU" --translate --guest freebsd "$TMP/fbstatic" 2>/dev/null | tr -d '\000')
if printf '%s' "$out" | grep -q "FB-LIBC-OK"; then
    echo "[fb] real FreeBSD libc static binary: $out"
    echo "DISTRO_FREEBSD_STATIC_PASS"
else
    echo "[fb] FAIL: got [$out]"; echo "DISTRO_FREEBSD_STATIC_FAIL"; exit 1
fi
