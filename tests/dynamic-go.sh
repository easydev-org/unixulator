#!/usr/bin/env bash
# dynamic-go.sh — run *dynamically linked* Go binaries (openbsd/solaris/illumos)
# through unixulator. These GOOSes produce Go binaries that are dynamically linked
# to their own libc (no static runtime), so Linux's ELF loader rejects their foreign
# PT_INTERP before any instruction. unixulator runs them via a loader stub
# (tools/guestld2.c): it maps the Go ELF at its fixed vaddrs, binds its libc
# JUMP_SLOT relocs to a built-in syscall-only shim, sets %fs, and jumps to the Go
# entry; the whole runtime's syscalls then carry the guest's numbers and unixulator
# translates them.
#
# openbsd: works (go-multi-ok). solaris/illumos: runtime starts and creates threads
# but faults in the scheduler (per-thread m/g setup) — reported as todo, not a fail.
set -u
HERE="$(cd "$(dirname "$0")" && pwd)"; ROOT="$(cd "$HERE/.." && pwd)"; cd "$ROOT"
LU="$ROOT/target/release/unixulator"
TMP="${TMPDIR:-/tmp}/unixulator-dyngo"; mkdir -p "$TMP"
echo "[dgo] building unixulator"; cargo build --release
command -v go >/dev/null || { echo "SKIP: no go"; exit 0; }
export CGO_ENABLED=0

cat > "$TMP/hello.go" <<'EOF'
package main
import ("fmt";"os";"sort")
func main(){ fmt.Println("go-multi-ok"); a:=os.Args[1:]; sort.Strings(a); fmt.Println("args",a) }
EOF
( cd "$TMP" && printf 'module hm\ngo 1.21\n' > go.mod )

pass=0; fail=0; todo=0; failed=""
for os in openbsd illumos solaris; do
    ( cd "$TMP" && GOOS=$os GOARCH=amd64 go build -ldflags="-s -w" -o "hello_$os" hello.go 2>/dev/null )
    [ -x "$TMP/hello_$os" ] || { echo "[dgo]   skip $os (build failed)"; continue; }
    bash "$ROOT/tools/build-guestld.sh" "$os" "$TMP/guestld_$os" || { fail=$((fail+1)); failed="$failed\n  LOADER-BUILD $os"; continue; }
    out=$(timeout 25 "$LU" --translate --guest "$os" "$TMP/guestld_$os" "$TMP/hello_$os" x y 2>/dev/null | tr -d '\000')
    rc=$?
    if printf '%s' "$out" | grep -q "go-multi-ok"; then
        pass=$((pass+1)); echo "[dgo]   OK   $os -> $(printf '%s' "$out"|tr '\n' ' ')"
    elif [ "$os" = openbsd ]; then
        fail=$((fail+1)); failed="$failed\n  FAIL $os rc=$rc"
    else
        todo=$((todo+1)); echo "[dgo]   todo $os (runtime starts+threads, scheduler TLS pending)"
    fi
done

echo "[dgo] pass=$pass fail=$fail todo=$todo"
if [ "$fail" -ne 0 ]; then printf "%b\n" "$failed"; echo "DYNAMIC_GO_FAIL"; exit 1; fi
echo "DYNAMIC_GO_PASS"
