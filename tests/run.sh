#!/usr/bin/env bash
# run.sh — verify the linuxulator traps+translates an UNMODIFIED Linux ELF.
#
# 1. build a plain static Linux binary (write + exit)
# 2. run it directly (baseline) and under the linuxulator
# 3. assert identical stdout and exit code
#
# Requires: gcc, a ptrace-capable kernel (yama ptrace_scope <= 1 or CAP_SYS_PTRACE).
set -eu
HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/.." && pwd)"
cd "$ROOT"

echo "[lu] building linuxulator"
cargo build --release

echo "[lu] building unmodified guest (tests/hello.c)"
gcc -static -O2 -o "$HERE/hello" "$HERE/hello.c"
file "$HERE/hello" | grep -q ELF || { echo "guest is not an ELF"; exit 1; }

base_out="$("$HERE/hello")"; base_code=$?
lu_out="$("$ROOT/target/release/linuxulator" "$HERE/hello")"; lu_code=$?

echo "[lu] baseline    : code=$base_code out=$(printf '%q' "$base_out")"
echo "[lu] linuxulator : code=$lu_code out=$(printf '%q' "$lu_out")"

[ "$base_code" = "$lu_code" ] || { echo "FAIL: exit code mismatch"; exit 1; }
[ "$base_out" = "$lu_out" ]  || { echo "FAIL: stdout mismatch"; exit 1; }
echo "LINUXULATOR_HELLO_PASS"
