#!/usr/bin/env bash
# static-libc.sh — prove unixulator runs *statically linked programs that use a
# libc* for every guest ABI (linux + 4 BSDs + solaris/illumos).
#
# Difference from tests/multi-os.sh: multi-os.sh uses a bare freestanding _start
# that calls the raw write/exit syscall itself (no libc at all). This suite links
# the test program against a *minimal shim libc* (write/read/exit + a real C
# `main` called from crt1), so it exercises the normal C runtime startup path
# (`_start` -> __libc_start_main -> main) that the real libc uses — but statically,
# with no PT_INTERP, so Linux can execve it and unixulator translates the guest
# syscall numbers.
#
# What this does NOT cover: *dynamically linked* binaries (PT_INTERP -> the
# guest's own ld.so + libc). Those need a user-space dynamic loader (relocation +
# symbol resolution + TLS), which is a separate subsystem; see FINDINGS.md.
#
# Requires: gcc (host, to build the freestanding static shim+crt), the unixulator
# binary. No qemu, no target-OS runtime needed.
set -u
HERE="$(cd "$(dirname "$0")" && pwd)"; ROOT="$(cd "$HERE/.." && pwd)"; cd "$ROOT"
LU="$ROOT/target/release/unixulator"
TMP="${TMPDIR:-/tmp}/unixulator-staticlibc"; mkdir -p "$TMP"
echo "[sl] building unixulator"; cargo build --release
[ -x "$LU" ] || { echo "FAIL: no $LU"; exit 1; }

# Per-OS syscall numbers for write/read/exit.
declare -A W=( [linux]=1 [freebsd]=4 [netbsd]=4 [openbsd]=4 [dragonfly]=4 [solaris]=4 [illumos]=4 )
declare -A R=( [linux]=0 [freebsd]=3 [netbsd]=3 [openbsd]=3 [dragonfly]=3 [solaris]=3 [illumos]=3 )
declare -A X=( [linux]=60 [freebsd]=1 [netbsd]=1 [openbsd]=1 [dragonfly]=1 [solaris]=1 [illumos]=1 )

# Shim libc: syscall wrappers with per-OS numbers + a `_start` that reads argc via
# %rdi (unixulator sets it for foreign guests; Linux puts argc at %rsp — the
# _start picks whichever is non-null) and calls main, then exit.
cat > "$TMP/shim.c" <<'EOF'
typedef unsigned long sz;
static long sc(long n,long a,long b,long c){
    long r;register long r10 __asm__("r10")=c;
    __asm__ volatile("syscall":"=a"(r):"a"(n),"D"(a),"S"(b),"d"(c),"r"(r10):"rcx","r11","memory");
    return r;
}
long write(int fd,const void*b,sz n){ return sc(WRITE_NR,fd,(long)b,(long)n); }
long read (int fd,void*b,sz n){ return sc(READ_NR ,fd,(long)b,(long)n); }
void _exit(int c){ sc(EXIT_NR,c,0,0); for(;;); }
EOF

cat > "$TMP/crt.S" <<'EOF'
/* minimal crt1: argc from %rdi (foreign) or %rsp (linux); call main(argc,argv) */
.globl _start
_start:
    xor %rbp,%rbp
    mov %rdi,%rax
    test %rax,%rax
    jnz 1f
    mov %rsp,%rax
1:  mov (%rax),%rdi
    lea 8(%rax),%rsi
    and $-16,%rsp
    sub $8,%rsp
    call main
    mov %eax,%edi
    call _exit
    hlt
EOF

cat > "$TMP/prog.c" <<'EOF'
extern long write(int,const void*,unsigned long);
static long fib(long n){ return n<2?n:fib(n-1)+fib(n-2); }
static void put(const char*s){ long n=0;while(s[n])n++; write(1,s,n); }
static void putu(unsigned long v){ char b[24];int i=23;b[23]=0;if(!v){put("0");return;}
    while(v){b[--i]='0'+(v%10);v/=10;} put(b+i); }
int main(int argc,char**argv){
    (void)argv;(void)argc;
    // real computation exercises the translated program's control flow + stack
    long f=fib(20);               // 6765
    unsigned long sum=0; for(int i=0;i<1000;i++) sum+=i*i;  // 332833500
    if(f!=6765){ put("FIB-BAD\n"); return 2; }
    if(sum!=332833500UL){ put("SUM-BAD\n"); return 3; }
    put("STATIC-LIBC-OK fib="); putu((unsigned long)f); put(" sum="); putu(sum); put("\n");
    return 0;
}
EOF

pass=0; fail=0; failed=""
for os in linux freebsd netbsd openbsd dragonfly solaris illumos; do
    gcc -c -fno-builtin -fno-stack-protector -fpic -o "$TMP/shim_$os.o" \
        -DWRITE_NR="${W[$os]}" -DREAD_NR="${R[$os]}" -DEXIT_NR="${X[$os]}" "$TMP/shim.c" 2>/dev/null
    gcc -c -fno-builtin -fno-stack-protector -fpic -o "$TMP/crt_$os.o" "$TMP/crt.S" 2>/dev/null
    gcc -c -fno-builtin -fno-stack-protector -fpic -o "$TMP/prog_$os.o" "$TMP/prog.c" 2>/dev/null
    # static, no PT_INTERP, fixed base 0x400000
    gcc -static -nostdlib -no-pie -Wl,-Ttext-segment=0x400000 \
        -o "$TMP/sl_$os" "$TMP/crt_$os.o" "$TMP/prog_$os.o" "$TMP/shim_$os.o" 2>/dev/null
    if [ ! -x "$TMP/sl_$os" ]; then fail=$((fail+1)); failed="$failed\n  BUILD-FAIL $os"; continue; fi
    out=$(timeout 8 "$LU" --translate --guest "$os" "$TMP/sl_$os" a b 2>&1); rc=$?
    if [ "$rc" = 0 ] && printf '%s' "$out" | grep -q "STATIC-LIBC-OK"; then
        pass=$((pass+1)); echo "[sl]   OK $os  (static + libc, write=${W[$os]} exit=${X[$os]})"
    else
        fail=$((fail+1)); failed="$failed\n  FAIL $os rc=$rc out=$(printf '%s' "$out"|head -1)"
    fi
done

echo "[sl] pass=$pass fail=$fail"
if [ "$fail" -ne 0 ]; then printf "%b\n" "$failed"; echo "STATIC_LIBC_FAIL"; exit 1; fi
echo "STATIC_LIBC_PASS"
