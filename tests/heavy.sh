#!/usr/bin/env bash
# heavy.sh — validate the linuxulator against heavy real static binaries:
#   * C static sqlite (transactions, file locks, pread/pwrite)
#   * Go (CGO_ENABLED=0) programs: hello, goroutines, file+json+regexp, sha256/primes,
#     multithreaded file I/O
#   * Go modernc.org/sqlite (pure-Go DB engine: transactions, locks, positioned I/O)
#
# Each runs directly and under the linuxulator; stdout+exit code must match.
# Requires: gcc, go, libsqlite3.a; and the binaries built by build-heavy.sh.
set -u
HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/.." && pwd)"
BINS="${HEAVY_BINS:-/tmp/staticbins}"
LU="$ROOT/target/release/linuxulator"

cd "$ROOT"
echo "[hv] building linuxulator"
cargo build --release

pass=0; fail=0; failed=""
cmp_run() {
    local name="$1"; shift
    local bin="$1"; shift
    local bcode lcode b l
    # clean any state the guest writes
    rm -f /tmp/lu_sqlite.db /tmp/gosql_test.db /tmp/gtf_*.txt /tmp/g_fileio.txt 2>/dev/null
    b="$("$bin" "$@" 2>&1)"; bcode=$?
    rm -f /tmp/lu_sqlite.db /tmp/gosql_test.db /tmp/gtf_*.txt /tmp/g_fileio.txt 2>/dev/null
    l="$("$LU" "$bin" "$@" 2>&1)"; lcode=$?
    if [ "$b" = "$l" ] && [ "$bcode" = "$lcode" ]; then
        pass=$((pass+1)); echo "[hv]   OK $name"
    else
        fail=$((fail+1)); failed="$failed\n  FAIL $name [$bcode/$lcode]\n    base: $(printf '%s' "$b"|head -2|tr '\n' '|')\n    lu:   $(printf '%s' "$l"|head -2|tr '\n' '|')"
    fi
}

[ -x "$BINS/gsqlite" ]   && cmp_run "c-sqlite"    "$BINS/gsqlite"
[ -x "$BINS/ghello" ]    && cmp_run "go-hello"    "$BINS/ghello" c b a
[ -x "$BINS/gconc" ]     && cmp_run "go-goroutine" "$BINS/gconc"
[ -x "$BINS/gfileio" ]   && cmp_run "go-fileio"   "$BINS/gfileio"
[ -x "$BINS/gcrypto" ]   && cmp_run "go-crypto"   "$BINS/gcrypto"
[ -x "$BINS/gthreadfile" ] && cmp_run "go-mt-file" "$BINS/gthreadfile"
[ -x "$BINS/gosqlite" ]  && cmp_run "go-sqlite"   "$BINS/gosqlite"

echo "[hv] pass=$pass fail=$fail"
if [ "$fail" -ne 0 ]; then printf "%b\n" "$failed"; echo "HEAVY_FAIL"; exit 1; fi
[ "$pass" -gt 0 ] || { echo "SKIP: no heavy binaries in $BINS"; exit 0; }
echo "HEAVY_STATIC_PASS"
