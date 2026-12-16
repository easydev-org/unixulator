#!/usr/bin/env bash
# busybox.sh — validate the linuxulator against a REAL static busybox binary.
#
# This is the strongest "static binary compat" test: busybox is a large, stripped,
# statically-linked glibc binary exercising dozens of syscalls (openat, getdents64,
# newfstatat, fstat, readlinkat, clock_gettime, getrandom, brk, ...). We run each
# applet directly and under the linuxulator and require identical stdout+exit code.
#
# The `_` environment variable is excluded from comparison: it is the shell's
# "last command" marker, and under the linuxulator it holds the linuxulator's own
# path (the guest inherits the supervisor's environment — correct behaviour).
#
# Requires: a static busybox at $BUSYBOX (default /bin/busybox), ptrace permission.
set -u
HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/.." && pwd)"
BUSYBOX="${BUSYBOX:-/bin/busybox}"

[ -x "$BUSYBOX" ] || { echo "SKIP: no static busybox at $BUSYBOX"; exit 0; }
file "$BUSYBOX" | grep -q "statically linked" || { echo "SKIP: $BUSYBOX is not static"; exit 0; }

cd "$ROOT"
echo "[bb] building linuxulator"
cargo build --release
LU="$ROOT/target/release/linuxulator"

# Drop the shell's "last command" marker from the guest env for a stable compare.
unset _

pass=0; fail=0; failed=""
run() {
    local bb lu bc lc
    bb="$("$BUSYBOX" "$@" 2>&1)"; bc=$?
    lu="$("$LU" "$BUSYBOX" "$@" 2>&1)"; lc=$?
    if [ "$bb" = "$lu" ] && [ "$bc" = "$lc" ]; then
        pass=$((pass+1))
    else
        fail=$((fail+1)); failed="$failed\n  FAIL [$bc/$lc] busybox $*"
        failed="$failed\n    base: $(printf '%s' "$bb" | head -2 | tr '\n' '|')"
        failed="$failed\n    lu:   $(printf '%s' "$lu" | head -2 | tr '\n' '|')"
    fi
}

run echo hello
run uname -a
run id
run pwd
run true
run false
run ls /
run ls -la /etc
run cat /etc/hostname
run seq 1 5
run wc -l /etc/hostname
run head -c 10 /etc/hostname
run tail -c 10 /etc/hostname
run grep root /etc/passwd
run date +%Y
run which sh
run basename /a/b/c
run dirname /a/b/c
run readlink /bin/sh
run find /etc -name hostname
run md5sum /etc/hostname
run printf 'abc\ndef\n'

echo "[bb] pass=$pass fail=$fail"
if [ "$fail" -ne 0 ]; then
    printf "%b\n" "$failed"
    echo "BUSYBOX_FAIL"
    exit 1
fi
echo "BUSYBOX_STATIC_PASS"
