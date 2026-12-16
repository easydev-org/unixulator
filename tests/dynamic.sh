#!/usr/bin/env bash
# dynamic.sh — validate the linuxulator's native mode against real DYNAMICALLY
# linked host programs. In native mode the guest is a real Linux process, so the
# dynamic linker, mmap of shared libraries, and every fd work natively — this runs
# python3, bash, git, perl, coreutils unmodified.
#
# Each program runs directly and under the linuxulator; stdout+exit code must match.
# Requires: python3, bash, git, perl, coreutils on the host (skips missing ones).
set -u
HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/.." && pwd)"
cd "$ROOT"
echo "[dy] building linuxulator"
cargo build --release
LU="$ROOT/target/release/linuxulator"

pass=0; fail=0; skip=0; failed=""
# run <desc> <prog> <args...>   (compares direct vs linuxulator)
run() {
    local desc="$1"; shift
    local prog="$1"; shift
    [ -x "$prog" ] || { skip=$((skip+1)); echo "[dy]   skip $desc ($prog absent)"; return; }
    local b l bc lc
    b="$("$prog" "$@" 2>&1)"; bc=$?
    l="$("$LU" "$prog" "$@" 2>&1)"; lc=$?
    if [ "$b" = "$l" ] && [ "$bc" = "$lc" ]; then
        pass=$((pass+1)); echo "[dy]   OK $desc"
    else
        fail=$((fail+1)); failed="$failed\n  FAIL $desc [$bc/$lc]\n    base: $(printf '%s' "$b"|head -3|tr '\n' '|')\n    lu:   $(printf '%s' "$l"|head -3|tr '\n' '|')"
    fi
}

run "python-arithmetic" /usr/bin/python3 -c 'print(sum(i*i for i in range(1000)))'
run "python-json+hashlib" /usr/bin/python3 -c 'import json,hashlib; print(json.dumps({"k":[1,2]}),hashlib.md5(b"easyos").hexdigest())'
run "python-fs"        /usr/bin/python3 -c 'import os; open("/tmp/dy_py.txt","w").write("hi"); print(os.path.getsize("/tmp/dy_py.txt"))'
run "bash-loop"        /bin/bash -c 'for i in 1 2 3; do echo b$i; done'
run "bash-arith"       /bin/bash -c 'echo $((6*7)) $((2**10))'
run "perl"             /usr/bin/perl -e 'print join(",", map {$_*$_} 1..5), "\n"'
run "coreutils-seq"    /usr/bin/seq 5
run "find"             /usr/bin/find /etc -maxdepth 1 -name hostname
# tr reads stdin (pipe), so compare explicitly rather than via run's argv form.
if [ -x /usr/bin/tr ]; then
    b=$(echo hello | /usr/bin/tr a-z A-Z); l=$(echo hello | "$LU" /usr/bin/tr a-z A-Z)
    if [ "$b" = "$l" ]; then pass=$((pass+1)); echo "[dy]   OK coreutils-tr"; else fail=$((fail+1)); failed="$failed\n  FAIL tr: [$b] vs [$l]"; fi
fi

# exec-chain + shell script + pipe (regression for PTRACE_O_TRACEEXEC):
if [ -x /usr/bin/gzip ] && [ -x /usr/bin/gunzip ] && [ -x /usr/bin/gzip ]; then
    echo "hello" > /tmp/dy_g.txt
    /usr/bin/gzip -c /tmp/dy_g.txt > /tmp/dy_g.gz
    b=$(/usr/bin/gunzip -c /tmp/dy_g.gz); l=$("$LU" /usr/bin/gunzip -c /tmp/dy_g.gz)
    if [ "$b" = "$l" ]; then pass=$((pass+1)); echo "[dy]   OK gunzip-exec-chain"; else fail=$((fail+1)); failed="$failed\n  FAIL gunzip: [$b] vs [$l]"; fi
fi
# a shell script with an `exec` builtin (forces PTRACE_EVENT_EXEC)
printf '#!/bin/sh\nexec /usr/bin/echo script-exec-ok\n' > /tmp/dy_sc.sh; chmod +x /tmp/dy_sc.sh
b=$(/tmp/dy_sc.sh); l=$("$LU" /tmp/dy_sc.sh)
if [ "$b" = "$l" ]; then pass=$((pass+1)); echo "[dy]   OK shell-exec-script"; else fail=$((fail+1)); failed="$failed\n  FAIL shell-exec: [$b] vs [$l]"; fi
[ -x /usr/bin/git ] && { g="$("$LU" /usr/bin/git --version 2>&1)"; case "$g" in git\ version*) pass=$((pass+1)); echo "[dy]   OK git-version ($g)";; *) fail=$((fail+1)); failed="$failed\n  FAIL git-version: $g";; esac; }

echo "[dy] pass=$pass fail=$fail skip=$skip"
if [ "$fail" -ne 0 ]; then printf "%b\n" "$failed"; echo "DYNAMIC_FAIL"; exit 1; fi
echo "DYNAMIC_PASS"
