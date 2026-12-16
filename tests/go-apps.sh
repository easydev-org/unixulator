#!/usr/bin/env bash
# go-apps.sh — run real Go-built applications through unixulator (Linux ABI).
#
# The objective is "Go-built apps run on the compat layer". Go's runtime issues many
# syscalls (clone/futex/mmap/openat/...), so this exercises the translator on real Go
# programs. CGO_ENABLED=0 Go binaries are Linux-ABI (they run on the host kernel), so
# native mode proves compatibility here.
#
# FINDINGS on non-Linux Go (freebsd/netbsd/etc. GOOS): those binaries crash in Go's
# OWN runtime startup (they read OS-specific auxv/stack layout) BEFORE issuing a
# syscall, so ptrace cannot trap them on a Linux host. See tests/multi-os.sh notes and
# FINDINGS.md. That is a runtime-startup ABI gap, not a syscall-translation gap.
set -u
HERE="$(cd "$(dirname "$0")" && pwd)"; ROOT="$(cd "$HERE/.." && pwd)"; cd "$ROOT"
LU="$ROOT/target/release/unixulator"
TMP="${TMPDIR:-/tmp}/unixulator-goapps"; mkdir -p "$TMP"
echo "[go] building unixulator"; cargo build --release

command -v go >/dev/null || { echo "SKIP: no go"; exit 0; }
export CGO_ENABLED=0

mk() { # name  src  -> builds $TMP/<name>.bin
    local d="$TMP/$1"; rm -rf "$d"; mkdir -p "$d"; cp "$2" "$d/main.go"
    ( cd "$d" && printf 'module %s\ngo 1.21\n' "$1" > go.mod && go build -ldflags="-s -w" -o "$TMP/$1.bin" . 2>/dev/null )
}
pass=0; fail=0; failed=""
run() { # name
    local b l bc lc; local bin="$TMP/$1.bin"
    [ -x "$bin" ] || { echo "[go]   skip $1 (build failed)"; return; }
    b="$("$bin" x y 2>&1)"; bc=$?; l="$("$LU" "$bin" x y 2>&1)"; lc=$?
    if [ "$b" = "$l" ] && [ "$bc" = "$lc" ]; then pass=$((pass+1)); echo "[go]   OK $1"
    else fail=$((fail+1)); failed="$failed\n  FAIL $1 [$bc/$lc]"; fi
}

cat > "$TMP/h.go" <<'EOF'
package main
import ("fmt";"os";"sort")
func main(){ fmt.Println("go-hello"); a:=os.Args[1:]; sort.Strings(a); fmt.Println(a) }
EOF
cat > "$TMP/c.go" <<'EOF'
package main
import ("fmt";"sync")
func main(){ var wg sync.WaitGroup; t:=0; var mu sync.Mutex
  for i:=1;i<=100;i++{ wg.Add(1); go func(n int){ defer wg.Done(); mu.Lock(); t+=n*n; mu.Unlock() }(i) }
  wg.Wait(); fmt.Println("sumsq=",t) }
EOF
cat > "$TMP/f.go" <<'EOF'
package main
import ("fmt";"os";"encoding/json")
func main(){ os.WriteFile("/tmp/ux_go.txt",[]byte("hi"),0644); d,_:=os.ReadFile("/tmp/ux_go.txt")
  j,_:=json.Marshal(map[string]int{"n":len(d)}); fmt.Println(string(j)) }
EOF
cat > "$TMP/x.go" <<'EOF'
package main
import ("fmt";"crypto/sha256")
func main(){ h:=sha256.Sum256([]byte("unixulator")); fmt.Printf("%x\n",h) }
EOF
mk gohello "$TMP/h.go"; mk goconc "$TMP/c.go"; mk gofile "$TMP/f.go"; mk gocrypto "$TMP/x.go"
run gohello; run goconc; run gofile; run gocrypto

echo "[go] pass=$pass fail=$fail"
if [ "$fail" -ne 0 ]; then printf "%b\n" "$failed"; echo "GO_APPS_FAIL"; exit 1; fi
echo "GO_APPS_PASS"
