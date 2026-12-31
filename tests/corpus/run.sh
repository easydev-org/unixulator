#!/usr/bin/env bash
# Real Linux binary corpus (P1.5) — host oracle half.
#
# Like windulator's tests/l2 and darwulator's tests/corpus_real: a set of real
# upstream Linux binaries are run with core behavioural assertions.  On the
# host they are trivially the oracle (the golden is their real output); inside
# easyos the same binaries exercise linuxserver.  This half runs every day on
# the Linux host without QEMU.
#
# Usage: bash tests/corpus/run.sh [--regen]
set -u
HERE="$(cd "$(dirname "$0")" && pwd)"
cd "$HERE"
regen=0; [ "${1:-}" = "--regen" ] && regen=1
mkdir -p golden
pass=0; fail=0; skip=0

run_one() {
  name="$1"; shift
  # skip if the binary is not installed
  if ! command -v "$1" >/dev/null 2>&1; then
    printf '%-16s SKIP (not installed: %s)\n' "$name" "$1"
    skip=$((skip+1)); return
  fi
  # optional stdin via CORPUS_STDIN env (so sed/awk/tr style tools are deterministic)
  if [ -n "${CORPUS_STDIN:-}" ]; then
    got="$(printf '%s' "$CORPUS_STDIN" | "$@" 2>&1)"
  else
    got="$("$@" 2>&1 < /dev/null)"
  fi
  rc=$?
  if [ -n "$got" ]; then got="rc=$rc
$got"; else got="rc=$rc"; fi
  if [ ! -f "golden/$name.txt" ] || [ "$regen" = 1 ]; then
    printf '%s' "$got" > "golden/$name.txt"
    printf '%-16s GOLDEN_WRITTEN\n' "$name"
    pass=$((pass+1)); return
  fi
  if [ "$got" = "$(cat "golden/$name.txt")" ]; then
    printf '%-16s ORACLE_OK\n' "$name"
    pass=$((pass+1))
  else
    printf '%-16s ORACLE_DRIFT\n' "$name"
    diff <(cat "golden/$name.txt") <(printf '%s\n' "$got") | head -10
    fail=$((fail+1))
  fi
}

# Each entry: name, command...  Keep outputs small & deterministic.
run_one "busybox_true"  busybox true
run_one "busybox_echo"  busybox echo corpus-ok
run_one "busybox_sh"    busybox sh -c 'echo pipe:$(echo hi | tr a-z A-Z)'
run_one "jq"            jq -c '.a|map(.*2)' <<< '{"a":[1,2,3]}'
CORPUS_STDIN=$'foo bar\nbaz qux\n' run_one "sed" sed 's/foo/bar/'
CORPUS_STDIN=$'one two\nthree four\n' run_one "awk" awk '{print NF, $1}'
run_one "sort_uniq"     sh -c 'printf "b\na\nb\n" | sort -u'
run_one "python3"       python3 -c 'import sys,json,os; print(sys.version_info[0], json.dumps({"k":1}))'
run_one "tar"           sh -c 'd=$(mktemp -d); echo x > $d/f; tar -cf $d/t.tar -C $d f && tar -tf $d/t.tar; rm -rf $d'
run_one "grep"          sh -c 'printf "one\ntwo\n" | grep -c two'

echo "summary: $pass passed, $skip skipped, $fail failed"
[ "$fail" -eq 0 ] && echo "CORPUS_HOST_ORACLE_PASS"
[ "$fail" -eq 0 ]
