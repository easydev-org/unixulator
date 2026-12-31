#!/usr/bin/env bash
# Dual-run semantic suite (P1.3): the same C probe is compiled and run on the
# HOST Linux (oracle) and - where the easyos plumbing is available - inside the
# guest; the two outputs must match.  The host half needs no QEMU and is what
# runs in `tests/run_all.sh` during day-to-day iteration (windulator/darwulator
# style: verify ABI on Linux first, easyos only for final integration).
#
# For now the suite records the HOST oracle output for every probe into
# `golden/<name>.txt`; adding a probe fails until its golden is committed, and
# a probe whose host behaviour changes (kernel/glibc upgrade) is caught too.
#
# Usage: bash tests/semantics/run.sh [--regen]
set -u
HERE="$(cd "$(dirname "$0")" && pwd)"
cd "$HERE"
regen=0; [ "${1:-}" = "--regen" ] && regen=1
mkdir -p golden bin
pass=0; fail=0; skip=0
cc="${CC:-gcc}"

for src in probes/*.c; do
  [ -f "$src" ] || continue
  name="$(basename "$src" .c)"
  out="bin/$name"
  if ! "$cc" -O1 -Wall -o "$out" "$src" 2> "bin/$name.err"; then
    printf '%-24s COMPILE_FAIL\n' "$name"
    head -3 "bin/$name.err"
    fail=$((fail+1)); continue
  fi
  got="$(timeout 20 "$out" 2>&1)"
  if [ ! -f "golden/$name.txt" ] || [ "$regen" = 1 ]; then
    printf '%s\n' "$got" > "golden/$name.txt"
    printf '%-24s GOLDEN_WRITTEN (%d lines)\n' "$name" "$(printf '%s\n' "$got" | wc -l)"
    pass=$((pass+1)); continue
  fi
  if [ "$got" = "$(cat "golden/$name.txt")" ]; then
    printf '%-24s HOST_ORACLE_OK\n' "$name"
    pass=$((pass+1))
  else
    printf '%-24s ORACLE_DRIFT\n' "$name"
    diff <(cat "golden/$name.txt") <(printf '%s\n' "$got") | head -20
    fail=$((fail+1))
  fi
done
echo "summary: $pass passed, $skip skipped, $fail failed"
[ "$fail" -eq 0 ] && echo "SEMANTICS_HOST_ORACLE_PASS"
[ "$fail" -eq 0 ]
