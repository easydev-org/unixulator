#!/usr/bin/env bash
# build-heavy.sh — build the heavy static guest binaries that tests/heavy.sh runs.
#
# Produces (into $OUT, default /tmp/staticbins):
#   gsqlite   C static sqlite (links libsqlite3.a; transactions, file locks)
#   ghello    Go hello + arg sort
#   gconc     Go goroutines/channels
#   gfileio   Go file I/O + json + regexp
#   gcrypto   Go sha256 + prime sieve
#   gthreadfile Go goroutines doing per-thread file I/O
#   gosqlite  Go modernc.org/sqlite (pure-Go DB engine)
#
# Requires: gcc, libsqlite3-dev (.a), go (>=1.21). No CGO needed for the Go ones.
set -eu
OUT="${HEAVY_BINS:-/tmp/staticbins}"
mkdir -p "$OUT"
HERE="$(cd "$(dirname "$0")" && pwd)"

echo "[build] C static sqlite -> $OUT/gsqlite"
gcc -static -O2 -o "$OUT/gsqlite" "$HERE/sqlite_guest.c" -lsqlite3 -lm -lpthread -ldl

export CGO_ENABLED=0 GOFLAGS=-mod=mod
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

go_build() { # name  srcdir
    ( cd "$2" && CGO_ENABLED=0 go build -ldflags="-s -w" -o "$OUT/$1" . )
}

# --- plain Go programs ---
mkdir -p "$tmp/ghello"; cat > "$tmp/ghello/main.go" <<'EOF'
package main
import ("fmt";"os";"sort";"strings")
func main(){ fmt.Println("hello from Go static")
  a:=os.Args[1:]; sort.Strings(a); fmt.Println("sorted args:", strings.Join(a,","))
  fmt.Printf("argc=%d\n", len(os.Args)) }
EOF
printf 'module ghello\ngo 1.21\n' > "$tmp/ghello/go.mod"
go_build ghello "$tmp/ghello"

mkdir -p "$tmp/gconc"; cat > "$tmp/gconc/main.go" <<'EOF'
package main
import ("fmt";"sync")
func main(){ var wg sync.WaitGroup; var mu sync.Mutex; t:=0
  for i:=1;i<=100;i++{ wg.Add(1); go func(n int){ defer wg.Done(); mu.Lock(); t+=n*n; mu.Unlock() }(i) }
  wg.Wait(); fmt.Println("sum of squares 1..100 =", t) }
EOF
printf 'module gconc\ngo 1.21\n' > "$tmp/gconc/go.mod"
go_build gconc "$tmp/gconc"

mkdir -p "$tmp/gfileio"; cat > "$tmp/gfileio/main.go" <<'EOF'
package main
import ("fmt";"os";"encoding/json";"regexp")
func main(){
  os.WriteFile("/tmp/g_fileio.txt",[]byte("line1\nline2\nline3\n"),0644)
  d,_:=os.ReadFile("/tmp/g_fileio.txt"); fmt.Printf("read %d bytes\n",len(d))
  m:=map[string]int{"a":1,"b":2}; j,_:=json.Marshal(m); fmt.Println("json:",string(j))
  re:=regexp.MustCompile(`l.ne\d`); fmt.Println("match:",re.FindAllString(string(d),-1)) }
EOF
printf 'module gfileio\ngo 1.21\n' > "$tmp/gfileio/go.mod"
go_build gfileio "$tmp/gfileio"

mkdir -p "$tmp/gcrypto"; cat > "$tmp/gcrypto/main.go" <<'EOF'
package main
import ("fmt";"crypto/sha256")
func main(){ h:=sha256.Sum256([]byte("hello easyos linuxulator")); fmt.Printf("sha256=%x\n",h)
  pr:=0; for i:=2;i<20000;i++{ ok:=true; for j:=2;j*j<=i;j++{ if i%j==0{ok=false;break} }; if ok{pr++} }
  fmt.Println("primes<20000 =", pr) }
EOF
printf 'module gcrypto\ngo 1.21\n' > "$tmp/gcrypto/go.mod"
go_build gcrypto "$tmp/gcrypto"

mkdir -p "$tmp/gthreadfile"; cat > "$tmp/gthreadfile/main.go" <<'EOF'
package main
import ("fmt";"os";"sync")
func main(){ var wg sync.WaitGroup; var mu sync.Mutex; res:=make([]string,4)
  for i:=0;i<4;i++{ wg.Add(1); go func(n int){ defer wg.Done()
    p:=fmt.Sprintf("/tmp/gtf_%d.txt",n); os.WriteFile(p,[]byte("data"),0644)
    d,err:=os.ReadFile(p)
    mu.Lock(); if err!=nil{ res[n]=fmt.Sprintf("thread %d ERR %v",n,err) } else { res[n]=fmt.Sprintf("thread %d read %d bytes",n,len(d)) }; mu.Unlock() }(i) }
  wg.Wait(); for _,s:=range res{ fmt.Println(s) }; fmt.Println("done") }
EOF
printf 'module gthreadfile\ngo 1.21\n' > "$tmp/gthreadfile/go.mod"
go_build gthreadfile "$tmp/gthreadfile"

# --- Go modernc.org/sqlite (needs module download) ---
echo "[build] Go modernc.org/sqlite -> $OUT/gosqlite (may fetch modules)"
mkdir -p "$tmp/gosqlite"; cat > "$tmp/gosqlite/main.go" <<'EOF'
package main
import ("database/sql";"fmt";_ "modernc.org/sqlite")
func main(){
  db,err:=sql.Open("sqlite","/tmp/gosql_test.db"); if err!=nil{fmt.Println("open",err);return}
  defer db.Close(); db.Exec("CREATE TABLE IF NOT EXISTS t(id INTEGER PRIMARY KEY,v TEXT,n INT)")
  tx,err:=db.Begin(); if err!=nil{fmt.Println("begin",err);return}
  for i:=1;i<=50;i++{ if _,e:=tx.Exec("INSERT INTO t(v,n) VALUES(?,?)",fmt.Sprintf("item%d",i),i*i);e!=nil{fmt.Println("ins",e);return} }
  if e:=tx.Commit();e!=nil{fmt.Println("commit",e);return}
  var c,sum int; db.QueryRow("SELECT count(*), COALESCE(sum(n),0) FROM t").Scan(&c,&sum)
  fmt.Printf("rows=%d sum=%d\n",c,sum)
  var v string; var n int; db.QueryRow("SELECT v,n FROM t ORDER BY n DESC LIMIT 1").Scan(&v,&n)
  fmt.Printf("top=%s %d\n",v,n) }
EOF
( cd "$tmp/gosqlite" && printf 'module gosqlite\ngo 1.21\n' > go.mod && \
  CGO_ENABLED=0 go get modernc.org/sqlite >/dev/null 2>&1 && \
  CGO_ENABLED=0 go build -ldflags="-s -w" -o "$OUT/gosqlite" . )

echo "[build] done -> $OUT"
ls -la "$OUT"
