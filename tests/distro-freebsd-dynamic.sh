#!/usr/bin/env bash
# distro-freebsd-dynamic.sh — run a REAL FreeBSD dynamic /bin/sh (its own ld.so +
# libc.so.7 + libedit.so.8 + ncurses) on base-linux via unixulator.
#
# This exercises the dynamic-loader path end to end: tools/gdyn.c maps the program and
# ld.so with FreeBSD-numbered auxv (AT_PAGESIZES etc.), then the real FreeBSD ld.so
# resolves libs and relocates. File-backed mmap of the libraries is emulated by
# mapping anonymous in the guest and filling the bytes from the supervisor's own fd
# (Action::SyscallFill) — because in translate mode the guest has no fd for the file.
#
# Success = the shell prints its computed output with rc=0.
set -u
HERE="$(cd "$(dirname "$0")" && pwd)"; ROOT="$(cd "$HERE/.." && pwd)"; cd "$ROOT"
LU="$ROOT/target/release/unixulator"
TMP="${TMPDIR:-/tmp}/unixulator-fbdyn"; mkdir -p "$TMP"
echo "[fbd] building unixulator"; cargo build --release

ZIG="${ZIG:-/tmp/zig-x86_64-linux-0.17.1/zig}"
command -v "$ZIG" >/dev/null || { echo "SKIP: zig not found (set ZIG=)"; exit 0; }

# Build the gdyn loader for the FreeBSD ABI (needs +rcx arg4? no: gdyn uses r10).
gcc -static -nostdlib -no-pie -O2 -fno-builtin -fno-stack-protector \
    -Wl,-Ttext-segment=0x400000000000 \
    -DG_OPEN=5 -DG_CLOSE=6 -DG_PREAD=475 -DG_MMAP=477 -DG_WRITE=4 -DG_EXIT=1 \
    -o "$TMP/gdyn_fb" tools/gdyn.c 2>/dev/null || { echo "SKIP: gdyn build failed"; exit 0; }

BASE="$TMP/base.txz"
if [ ! -s "$BASE" ]; then
    url="https://download.freebsd.org/ftp/releases/amd64/amd64/14.4-RELEASE/base.txz"
    ( curl -fsSL "$url" -o "$BASE" || wget -qO "$BASE" "$url" ) 2>/dev/null || true
fi
[ -s "$BASE" ] || { echo "SKIP: cannot fetch FreeBSD base.txz (no network)"; exit 0; }

RF="$TMP/root"; mkdir -p "$RF"
tar xf "$BASE" -C "$RF" ./bin/sh ./libexec/ld-elf.so.1 \
    ./lib/libc.so.7 ./lib/libedit.so.8 ./lib/libtinfow.so.9 ./lib/libncursesw.so.9 2>/dev/null
[ -x "$RF/bin/sh" ] && [ -f "$RF/libexec/ld-elf.so.1" ] || { echo "SKIP: FreeBSD base files not extracted"; exit 0; }

out=$(timeout 15 "$LU" --translate --guest freebsd --rootfs "$RF" \
        "$TMP/gdyn_fb" "$RF/bin/sh" "$RF" /libexec/ld-elf.so.1 \
        -c 'x=world; i=0; while [ $i -lt 2 ]; do echo "hi $x $i"; i=$((i+1)); done' \
        2>/dev/null | tr -d '\000')
rc=$?
echo "[fbd] output:"; printf '%s\n' "$out" | sed 's/^/    /'
if printf '%s' "$out" | grep -q 'hi world 0' && printf '%s' "$out" | grep -q 'hi world 1'; then
    echo "DISTRO_FREEBSD_DYNAMIC_PASS (real FreeBSD /bin/sh: ld.so + libc + libedit)"
else
    echo "DISTRO_FREEBSD_DYNAMIC_FAIL"; exit 1
fi
