#!/usr/bin/env bash
# multi-os.sh — run unixulator's translate backend against foreign-OS ABI binaries.
#
# What this PROVES: unixulator traps and translates the syscalls of binaries built
# for Linux, FreeBSD, NetBSD, OpenBSD, DragonFly, Solaris, and illumos — one engine,
# per-guest syscall-number tables (src/guest/*). The test binaries are freestanding
# (no libc, no runtime), so they reach their `write`/`exit` syscall immediately and
# the translation is exercised end-to-end.
#
# What it does NOT prove (see FINDINGS below): Go/glibc *runtime* binaries from
# non-Linux OSes crash in their own startup (they read OS-specific auxv/stack layout)
# BEFORE issuing any syscall, so ptrace can't trap them on a Linux host. Those need a
# matching-OS host or the easyos self-loading backend — a runtime-startup ABI issue,
# not a syscall-translation one.
#
# Requires: gcc (freestanding build), the unixulator binary. No qemu.
set -u
HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/.." && pwd)"
LU="$ROOT/target/release/unixulator"
TMP="${TMPDIR:-/tmp}/unixulator-multios"
mkdir -p "$TMP"

cd "$ROOT"
echo "[multi] building unixulator"
cargo build --release
[ -x "$LU" ] || { echo "FAIL: no $LU"; exit 1; }

# write/exit syscall numbers per OS. Linux: write=1 exit=60. 4.4BSD/SVR4: write=4 exit=1.
declare -A W=( [linux]=1 [freebsd]=4 [netbsd]=4 [openbsd]=4 [dragonfly]=4 [solaris]=4 [illumos]=4 )
declare -A X=( [linux]=60 [freebsd]=1 [netbsd]=1 [openbsd]=1 [dragonfly]=1 [solaris]=1 [illumos]=1 )

cat > "$TMP/multi.c" <<'EOF'
/* freestanding; WRITE_NR/EXIT_NR via -D. Emits "MULTI-OK\n" then exits. */
static long sys(long n,long a,long b,long c){
  long r; __asm__ volatile("syscall":"=a"(r):"a"(n),"D"(a),"S"(b),"d"(c):"rcx","r11","memory"); return r;
}
void _start(void){
  sys(WRITE_NR, 1, (long)"MULTI-OK\n", 9);
  sys(EXIT_NR, 0, 0, 0);
  for(;;){}
}
EOF

pass=0; fail=0; failed=""
for os in linux freebsd netbsd openbsd dragonfly solaris illumos; do
    gcc -static -nostdlib -no-pie -Wl,-Ttext-segment=0x400000 \
        -DWRITE_NR="${W[$os]}" -DEXIT_NR="${X[$os]}" \
        -o "$TMP/m_$os" "$TMP/multi.c" 2>/dev/null
    out=$(timeout 8 "$LU" --translate --guest "$os" "$TMP/m_$os" 2>&1); rc=$?
    if [ "$rc" = 0 ] && printf '%s' "$out" | grep -q "MULTI-OK"; then
        pass=$((pass+1)); echo "[multi]   OK $os guest translated write(${W[$os]})+exit(${X[$os]})"
    else
        fail=$((fail+1)); failed="$failed\n  FAIL $os rc=$rc out=$(printf '%s' "$out"|head -1)"
    fi
done

echo "[multi] pass=$pass fail=$fail"
if [ "$fail" -ne 0 ]; then printf "%b\n" "$failed"; echo "MULTI_OS_FAIL"; exit 1; fi
echo "MULTI_OS_PASS"
