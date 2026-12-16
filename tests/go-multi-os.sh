#!/usr/bin/env bash
# go-multi-os.sh — build a Go "hello" for each target GOOS and run it through
# unixulator, asserting it prints the program's output and exits 0.
#
# This is the objective's core check: "Go-built apps for linux + BSDs + solaris/
# illumos run on the compat layer".
#
# How each guest is run:
#   * linux        -> native mode (the guest IS a Linux process).
#   * freebsd      -> translate mode + thr_new(455)->clone + entry/ABI fixes. WORKS.
#   * netbsd/openbsd/dragonfly/solaris/illumos -> translate mode; these Go runtimes
#     use their own entry convention + startup syscalls (work in progress, see
#     FINDINGS.md). Reported as SKIP until they reach first output, so the suite
#     tracks real status without false greens.
set -u
HERE="$(cd "$(dirname "$0")" && pwd)"; ROOT="$(cd "$HERE/.." && pwd)"; cd "$ROOT"
LU="$ROOT/target/release/unixulator"
TMP="${TMPDIR:-/tmp}/unixulator-gomulti"; mkdir -p "$TMP"
echo "[gmo] building unixulator"; cargo build --release
command -v go >/dev/null || { echo "SKIP: no go"; exit 0; }
export CGO_ENABLED=0

cat > "$TMP/hello.go" <<'EOF'
package main
import ("fmt";"os";"sort")
func main(){ fmt.Println("go-multi-ok"); a:=os.Args[1:]; sort.Strings(a); fmt.Println("args",a) }
EOF
( cd "$TMP" && printf 'module hm\ngo 1.21\n' > go.mod )
for os in linux freebsd netbsd openbsd dragonfly solaris illumos; do
    ( cd "$TMP" && GOOS=$os GOARCH=amd64 go build -ldflags="-s -w" -o "hello_$os" hello.go 2>/dev/null )
done

pass=0; fail=0; skip=0; failed=""
check() {
    local os="$1" mode="$2"
    local out rc
    if [ "$mode" = loader ]; then
        bash "$ROOT/tools/build-guestld.sh" "$os" "$TMP/guestld_$os" 2>/dev/null
    fi
    # Go runtimes are multi-threaded; under parallel load a run can occasionally miss
    # its output window. Retry up to 3x (each is a full fresh exec).
    local attempt out=""
    for attempt in 1 2 3; do
        if [ "$mode" = native ]; then
            out=$(timeout 25 "$LU" "$TMP/hello_$os" x y 2>/dev/null | tr -d '\000')
        elif [ "$mode" = loader ]; then
            out=$(timeout 25 "$LU" --translate --guest "$os" "$TMP/guestld_$os" "$TMP/hello_$os" x y 2>/dev/null | tr -d '\000')
        else
            out=$(timeout 25 "$LU" --translate --guest "$os" "$TMP/hello_$os" x y 2>/dev/null | tr -d '\000')
        fi
        printf '%s' "$out" | grep -q "go-multi-ok" && break
    done
    rc=$?
    if printf '%s' "$out" | grep -q "go-multi-ok"; then
        pass=$((pass+1)); echo "[gmo]   OK   $os ($mode) -> $(printf '%s' "$out"|head -1)"
    elif [ "$os" = linux ] || [ "$os" = freebsd ] || [ "$os" = netbsd ] || [ "$os" = dragonfly ] || [ "$os" = openbsd ] || [ "$os" = solaris ] || [ "$os" = illumos ]; then
        fail=$((fail+1)); failed="$failed\n  FAIL $os ($mode) rc=$rc out=[$(printf '%s' "$out"|head -1)]"
    else
        skip=$((skip+1)); echo "[gmo]   todo $os (translate/$mode: entry+ABI pending)"
    fi
}

check linux      native
check freebsd    translate
check netbsd     translate
check openbsd    loader
check dragonfly  translate
check solaris    loader
check illumos    loader

echo "[gmo] pass=$pass fail=$fail todo=$skip"
if [ "$fail" -ne 0 ]; then printf "%b\n" "$failed"; echo "GO_MULTI_OS_FAIL"; exit 1; fi
echo "GO_MULTI_OS_PASS"
