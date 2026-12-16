#!/usr/bin/env bash
# toolchain.sh — broad dynamic-program matrix for native mode: run common distro
# tools unmodified under the linuxulator and require identical stdout + exit code.
# This is the "does it work with the everyday toolchain" gate. Tools read stdin
# via pipes (not `run`'s argv), so those are compared explicitly.
set -u
HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/.." && pwd)"
cd "$ROOT"
echo "[tc] building linuxulator"
cargo build --release
LU="$ROOT/target/release/linuxulator"

pass=0; fail=0; skip=0; failed=""
run() { local d="$1" prog="$2"; shift 2
    [ -x "$prog" ] || { skip=$((skip+1)); return; }
    local b l bc lc; b="$("$prog" "$@" 2>&1)"; bc=$?; l="$("$LU" "$prog" "$@" 2>&1)"; lc=$?
    if [ "$b" = "$l" ] && [ "$bc" = "$lc" ]; then pass=$((pass+1)); else fail=$((fail+1));
        failed="$failed\n  FAIL $d [$bc/$lc]\n    b:$(printf '%s' "$b"|head -1)\n    l:$(printf '%s' "$l"|head -1)"; fi
}
# stdin-driven tools compared via a helper that pipes a fixed input.
pipe() { local d="$1" prog="$2" input="$3"; shift 3
    [ -x "$prog" ] || { skip=$((skip+1)); return; }
    local b l bc lc; b="$(printf '%s' "$input" | "$prog" "$@" 2>&1)"; bc=$?
    l="$(printf '%s' "$input" | "$LU" "$prog" "$@" 2>&1)"; lc=$?
    if [ "$b" = "$l" ] && [ "$bc" = "$lc" ]; then pass=$((pass+1)); else fail=$((fail+1));
        failed="$failed\n  FAIL $d [$bc/$lc]\n    b:$(printf '%s' "$b"|head -1)\n    l:$(printf '%s' "$l"|head -1)"; fi
}

run sed       /usr/bin/sed 's/a/A/' /etc/hostname
run awk       /usr/bin/awk 'BEGIN{print 1+1}'
run cut       /usr/bin/cut -c1-3 /etc/hostname
run sort      /usr/bin/sort /etc/passwd
run uniq      /usr/bin/uniq -c /etc/passwd
run wc        /usr/bin/wc -l /etc/passwd
run head      /usr/bin/head -3 /etc/passwd
run tail      /usr/bin/tail -2 /etc/passwd
run basename  /usr/bin/basename /a/b/c.txt .txt
run dirname   /usr/bin/dirname /a/b/c
run stat      /usr/bin/stat -c '%s' /etc/hostname
run du        /usr/bin/du -s /etc/hostname
run cksum     /usr/bin/cksum /etc/hostname
run od        /usr/bin/od -c /etc/hostname
run gzip      /usr/bin/gzip -c /etc/hostname
run md5sum    /usr/bin/md5sum /etc/hostname
run sha256sum /usr/bin/sha256sum /etc/hostname
run tar-ver   /usr/bin/tar --version

pipe tr  /usr/bin/tr a-z A-Z "hello"
pipe tee /usr/bin/tee /tmp/tc_tee.txt "tee-line" 2>/dev/null
pipe grep /usr/bin/grep root "/etc/passwd"
pipe cat /usr/bin/cat ""  # cat with no stdin is fine (empty)

echo "[tc] pass=$pass fail=$fail skip=$skip"
if [ "$fail" -ne 0 ]; then printf "%b\n" "$failed"; echo "TOOLCHAIN_FAIL"; exit 1; fi
echo "TOOLCHAIN_PASS"
