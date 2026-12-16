#!/usr/bin/env bash
# production.sh — heaviest realistic workloads in native mode: a real compiler
# (gcc fork/exec of cc1/as/ld + temp files + mmap), a scripting language running a
# real algorithm (recursion + memo + json + file), and concurrent shell jobs.
# Each is compared direct vs under the linuxulator (stdout+exit code).
set -u
HERE="$(cd "$(dirname "$0")" && pwd)"; ROOT="$(cd "$HERE/.." && pwd)"; cd "$ROOT"
echo "[pr] building linuxulator"; cargo build --release
LU="$ROOT/target/release/linuxulator"
pass=0; fail=0; skip=0; failed=""
chk(){ local d="$1" b l bc lc; b=$(eval "$2" 2>&1); bc=$?; l=$(eval "$3" 2>&1); lc=$?
  if [ "$b" = "$l" ] && [ "$bc" = "$lc" ]; then pass=$((pass+1)); echo "[pr]   OK $d";
  else fail=$((fail+1)); failed="$failed\n  FAIL $d [$bc/$lc]\n    b:$(printf '%s' "$b"|head -2|tr '\n' '|')\n    l:$(printf '%s' "$l"|head -2|tr '\n' '|')"; fi; }

# 1) gcc compiles a program (multi-process: cc1/as/ld), then run it.
if [ -x /usr/bin/gcc ]; then
  cat > /tmp/pr_prog.c <<'EOF'
#include <stdio.h>
int main(){ for(int i=0;i<3;i++) printf("v%d\n",i*i); return 0; }
EOF
  chk gcc-compile "gcc -O2 -o /tmp/pr_a /tmp/pr_prog.c && /tmp/pr_a" \
                  "$LU /usr/bin/gcc -O2 -o /tmp/pr_b /tmp/pr_prog.c && /tmp/pr_b"
else skip=$((skip+1)); fi

# 2) python: recursion + memo + json + file round-trip.
if [ -x /usr/bin/python3 ]; then
  cat > /tmp/pr_algo.py <<'EOF'
import functools, json
@functools.lru_cache(maxsize=None)
def fib(n): return n if n<2 else fib(n-1)+fib(n-2)
d=sorted([5,2,8,1,9,3], reverse=True)
open("/tmp/pr_out.txt","w").write(json.dumps({"fib":fib(20),"sorted":d}))
print(open("/tmp/pr_out.txt").read())
EOF
  chk python-algo "/usr/bin/python3 /tmp/pr_algo.py" "$LU /usr/bin/python3 /tmp/pr_algo.py"
else skip=$((skip+1)); fi

# 3) concurrent shell jobs (fork many children + wait).
if [ -x /bin/bash ]; then
  chk shell-concurrent 'bash -c "for i in 1 2 3 4; do (echo j\$i) & done; wait"' \
                       "$LU /bin/bash -c \"for i in 1 2 3 4; do (echo j\\\$i) & done; wait\""
else skip=$((skip+1)); fi

echo "[pr] pass=$pass fail=$fail skip=$skip"
if [ "$fail" -ne 0 ]; then printf "%b\n" "$failed"; echo "PRODUCTION_FAIL"; exit 1; fi
echo "PRODUCTION_PASS"
