#!/usr/bin/env bash
# easyos-linux-server.sh — route B: user-space Linux ABI kernel server on easyos.
#
# The server (tests/easyos/linuxserver) owns the Linux state (processes, VSpaces,
# page tables as Frame objects, VFS/fds, ELF loading, mmap/brk) in ring 3 and
# drives guests only through the microkernel's mechanism primitives:
#   TCB_CREATE / TCB_SET_TRAP_FRAME / TCB_SET_HANDLER / TCB_SET_TLS / TCB_RESUME
#   VSPACE_MAP / VSPACE_UNMAP / VSPACE_PROTECT / OBJ_CREATE(Frame|VSpace) /
#   FRAME_MAP / FRAME_UNMAP.
# Guest memory is accessed by mapping the guest's Frame caps into the server
# (FRAME_MAP), zero-copy.
#
# Two phases:
#   1) static raw Linux guest (write/mmap/brk/getpid/exit + demand pager)
#   2) REAL Debian trixie dynamic userland: ld.so + libc + /bin/dash running
#      `echo ...; cat /etc/os-release` — fork + execve of /bin/cat.
#
# Requires: EASY_KERNEL (kernel ABI v2 with shared trap frames), EASYRT_DIR
# (easyrt with shared trap-frame API), DEB_ROOTFS (Debian trixie rootfs),
# gcc, cargo/rustc x86_64-unknown-none, qemu-system-x86_64 + /dev/kvm.
set -eu
HERE="$(cd "$(dirname "$0")" && pwd)"; ROOT="$(cd "$HERE/.." && pwd)"
: "${EASY_KERNEL:?set EASY_KERNEL}"; : "${EASYRT_DIR:?set EASYRT_DIR}"
DEB_ROOTFS="${DEB_ROOTFS:-/tmp/debtrixie/rootfs}"
KERNEL="$EASY_KERNEL/build/kernel.elf"
SRC="$HERE/easyos/linuxserver"
WORK="${TMPDIR:-/tmp}/ux-easyos-linuxserver"; rm -rf "$WORK"; mkdir -p "$WORK/src" "$WORK/.cargo"
[ -f "$KERNEL" ] || { echo "SKIP: kernel not built"; exit 0; }

build_server() {
    local tag="$1"
    rm -rf "$WORK/target/x86_64-unknown-none/release/linuxserver" 2>/dev/null || true
    ( cd "$WORK" && export PATH="$HOME/.cargo/bin:$PATH"; cargo build --release --offline ) 2>&1 | grep -E '^error|Finished' | tail -2
    local out="$WORK/linuxserver.$tag"
    cp "$WORK/target/x86_64-unknown-none/release/linuxserver" "$out"
    echo "$out"
}

cp "$SRC/src/main.rs" "$WORK/src/main.rs"
cp "$SRC/build.rs" "$WORK/build.rs"
cat > "$WORK/Cargo.toml" <<CEOF
[package]
name = "linuxserver"
version = "0.1.0"
edition = "2021"
build = "build.rs"
[[bin]]
name = "linuxserver"
path = "src/main.rs"
[dependencies]
easyrt = { path = "$EASYRT_DIR" }
[profile.release]
opt-level = 2
CEOF
cat > "$WORK/.cargo/config.toml" <<'CEOF'
[build]
target = "x86_64-unknown-none"
[target.x86_64-unknown-none]
rustflags = [
  "-C","panic=abort",
  "-C","relocation-model=pic",
  "-C","opt-level=2",
  "-C","debuginfo=0",
  "-C","link-arg=-nostdlib",
  "-C","link-arg=-static",
  "-C","link-arg=-no-pie",
  "-C","link-arg=--image-base=0x8000000000",
  "-C","link-arg=--build-id=none",
]
CEOF

# ---------- Phase 1: static raw Linux guest ----------
echo "[eos-lsrv] phase 1: static raw Linux guest (write/mmap/brk/getpid/pager)"
cat > "$WORK/guest.c" <<'CEOF'
static long sc3(long n,long a,long b,long c){long r;__asm__ volatile("syscall":"=a"(r):"a"(n),"D"(a),"S"(b),"d"(c):"rcx","r11","memory");return r;}
static long sc6(long n,long a,long b,long c,long d,long e,long f){long r;register long r10 __asm__("r10")=d;register long r8 __asm__("r8")=e;register long r9 __asm__("r9")=f;__asm__ volatile("syscall":"=a"(r):"a"(n),"D"(a),"S"(b),"d"(c),"r"(r10),"r"(r8),"r"(r9):"rcx","r11","memory");return r;}
static void wr(const char*s,long n){sc3(1,1,(long)s,n);}
void _start(void){
  wr("HELLO-FROM-LINUX-GUEST\n",23);
  long p=sc6(9,0x9100000000L,0x2000,3,0x32,-1,0);
  if(p==0x9100000000L){*(volatile char*)p='A';*(volatile char*)(p+0x1000)='B';wr("MMAP-OK\n",8);}else wr("MMAP-FAIL\n",10);
  long b=sc3(12,0,0,0);
  if(b>0)wr("BRK-OK\n",7);
  long pid=sc3(39,0,0,0);
  if(pid>0)wr("PID-OK\n",7);
  volatile char*q=(volatile char*)0x9200000000L; *q='P';
  if(*q=='P')wr("PAGER-OK\n",9);
  wr("BYE-FROM-LINUX-GUEST\n",21);
  sc3(60,0,0,0);
  for(;;){}
}
CEOF
gcc -static -nostdlib -no-pie -O2 -fno-builtin -fno-stack-protector \
    -Wl,-Ttext-segment=0x8000000000 -Wl,-e,_start \
    -o "$WORK/guest.elf" "$WORK/guest.c" || { echo "SKIP: gcc cannot build guest"; exit 0; }
printf "/bin/guest\0" > "$WORK/argv1.bin"
( cd "$WORK" && export PATH="$HOME/.cargo/bin:$PATH" LSRV_PROG=/bin/guest LSRV_ARGV="$WORK/argv1.bin" LSRV_GUEST_ELF="$WORK/guest.elf" LSRV_FILES="" LSRV_DIRS="" && cargo build --release --offline ) 2>&1 | grep -E '^error|Finished' | tail -2
IMG1="$WORK/target/x86_64-unknown-none/release/linuxserver"
[ -f "$IMG1" ] || { echo "FAIL: phase1 build"; exit 1; }
LOG1="$WORK/serial1.log"
timeout 25 qemu-system-x86_64 -machine microvm,accel=kvm -cpu host -smp 1 -m 512M \
    -nographic -no-reboot -global virtio-mmio.force-legacy=false \
    -kernel "$KERNEL" -initrd "$IMG1" > "$LOG1" 2>&1 || true
OUT1=$(tr -d '\000' < "$LOG1")
printf '%s\n' "$OUT1" | grep -aE 'HELLO-FROM|MMAP-|BRK-|PID-|PAGER-|BYE-FROM' | head -8
for m in HELLO-FROM-LINUX-GUEST MMAP-OK BRK-OK PID-OK PAGER-OK BYE-FROM-LINUX-GUEST; do
    if ! printf '%s' "$OUT1" | grep -q "$m"; then echo "EASYOS_LINUX_SERVER_FAIL (phase1: $m)"; exit 1; fi
done

# ---------- Phase 2: real Debian dynamic dash + cat ----------
DASH="$DEB_ROOTFS/bin/dash"; CAT="$DEB_ROOTFS/bin/cat"
LIBC="$DEB_ROOTFS/lib/x86_64-linux-gnu/libc.so.6"
LDSO="$DEB_ROOTFS/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2"
OSREL="$DEB_ROOTFS/etc/os-release"
if [ -f "$DASH" ] && [ -f "$CAT" ] && [ -f "$LIBC" ] && [ -f "$LDSO" ] && [ -f "$OSREL" ]; then
    echo "[eos-lsrv] phase 2: Debian trixie dynamic /bin/dash -> fork/exec /bin/cat /etc/os-release"
    printf '/bin/dash\0-c\0echo DEBIAN-ON-LINUXSERVER; cat /etc/os-release\0' > "$WORK/argv2.bin"
    FILES="/bin/dash=$DASH;/bin/cat=$CAT"
    FILES="$FILES;/lib64/ld-linux-x86-64.so.2=$LDSO;/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2=$LDSO"
    FILES="$FILES;/lib/x86_64-linux-gnu/libc.so.6=$LIBC;/etc/os-release=$OSREL;"
    DIRS="/bin;/etc;/lib;/lib64;/lib/x86_64-linux-gnu;/usr;/usr/bin"
    ( cd "$WORK" && export PATH="$HOME/.cargo/bin:$PATH" LSRV_PROG=/bin/dash LSRV_ARGV="$WORK/argv2.bin" LSRV_GUEST_ELF="" LSRV_FILES="$FILES" LSRV_DIRS="$DIRS" && cargo build --release --offline ) 2>&1 | grep -E '^error|Finished' | tail -2
    IMG2="$WORK/target/x86_64-unknown-none/release/linuxserver"
    [ -f "$IMG2" ] || { echo "FAIL: phase2 build"; exit 1; }
    LOG2="$WORK/serial2.log"
    timeout 30 qemu-system-x86_64 -machine microvm,accel=kvm -cpu host -smp 1 -m 512M \
        -nographic -no-reboot -global virtio-mmio.force-legacy=false \
        -kernel "$KERNEL" -initrd "$IMG2" > "$LOG2" 2>&1 || true
    OUT2=$(tr -d '\000' < "$LOG2")
    printf '%s\n' "$OUT2" | grep -aE 'DEBIAN-ON-LINUXSERVER|PRETTY_NAME|ID=debian|VERSION_ID|fatal fault' | head -8
    if printf '%s' "$OUT2" | grep -q 'DEBIAN-ON-LINUXSERVER' \
       && printf '%s' "$OUT2" | grep -q 'PRETTY_NAME="Debian GNU/Linux 13 (trixie)"' \
       && printf '%s' "$OUT2" | grep -q 'ID=debian'; then
        echo "EASYOS_LINUX_SERVER_PASS (user-space Linux server: static guest + Debian dynamic dash/cat fork+exec on easyos)"
    else
        echo "EASYOS_LINUX_SERVER_FAIL (phase2)"; exit 1
    fi
else
    echo "[eos-lsrv] phase 2 skipped (no Debian rootfs at $DEB_ROOTFS)"
    echo "EASYOS_LINUX_SERVER_PASS (user-space Linux server: static guest; phase 2 skipped)"
fi
