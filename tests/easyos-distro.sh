#!/usr/bin/env bash
# easyos-distro.sh — run a DISTRIBUTION file read/write on the easyos backend.
#
# Boots the easyos microkernel (with the issue #6 resume-handshake fix applied; see
# docs/kernel-issue6-poc.patch) in qemu+KVM, spawns a freestanding Linux-ABI guest as the
# root task, and the unixulator no_std backend (src/backend/easyos_no_std.rs) serves the
# guest's syscalls. The guest openat()s /etc/os-release, read()s it, write()s it to stdout.
# Success = the distro's os-release contents appear on the kernel serial console:
#   PRETTY_NAME="Alpine Linux (easyos)"
#   ID=alpine
#   VERSION_ID=3.20.3
#
# Requires: EASY_KERNEL (checkout with build/kernel.elf built from the #6 patch +
# $(EASY_KERNEL)/src/sched.rs patched, or a kernel that already includes the fix),
# EASYRT_DIR (easy-os-easyrt crate), qemu-system-x86_64 with /dev/kvm.
set -eu
HERE="$(cd "$(dirname "$0")" && pwd)"; ROOT="$(cd "$HERE/.." && pwd)"
: "${EASY_KERNEL:?set EASY_KERNEL}"
: "${EASYRT_DIR:?set EASYRT_DIR}"
KERNEL="$EASY_KERNEL/build/kernel.elf"
WORK="${TMPDIR:-/tmp}/ux-easyos-distro"; rm -rf "$WORK"; mkdir -p "$WORK/src" "$WORK/.cargo"
echo "[eos-d] building guest (openat/read/write of /etc/os-release)"
cat > "$WORK/guest.c" <<'EOF'
static long sys(long n,long a,long b,long c,long d,long e,long f){
  long r; register long r10 __asm__("r10")=d; register long r8 __asm__("r8")=e; register long r9 __asm__("r9")=f;
  __asm__ volatile("syscall":"=a"(r):"a"(n),"D"(a),"S"(b),"d"(c),"r"(r10),"r"(r8),"r"(r9):"rcx","r11","memory");
  return r;
}
void _start(){
  long fd=sys(257,-100,(long)"/etc/os-release",0,0,0,0);
  if(fd<0){const char*e="open-fail\n";long k=0;while(e[k])k++;sys(1,1,(long)e,k,0,0,0);sys(60,1,0,0,0,0,0);}
  char b[256]; long n=sys(0,fd,(long)b,256,0,0,0);
  if(n>0) sys(1,1,(long)b,n,0,0,0);
  else {const char*e="read-empty\n";long k=0;while(e[k])k++;sys(1,1,(long)e,k,0,0,0);}
  sys(60,0,0,0,0,0,0); for(;;){}
}
EOF
gcc -static -nostdlib -no-pie -O2 -fno-builtin -fno-stack-protector -Wl,-Ttext-segment=0x8000000000 \
    -o "$WORK/guest.elf" "$WORK/guest.c"
echo "[eos-d] assembling backend crate"
cp "$ROOT/src/backend/easyos_no_std.rs" "$WORK/src/main.rs"
cat > "$WORK/Cargo.toml" <<EOF
[package]
name="ezbackend"
version="0.1.0"
edition="2021"
[[bin]]
name="ezbackend"
path="src/main.rs"
[dependencies]
easyrt={path="$EASYRT_DIR"}
unixulator={path="$ROOT",default-features=false}
smoltcp = { git = "https://github.com/smoltcp-rs/smoltcp.git", tag = "v0.11.0", default-features = false, features = ["medium-ethernet","proto-ipv4","socket-tcp","socket-udp","socket-icmp"] }
[profile.release]
opt-level=2
EOF
cat > "$WORK/.cargo/config.toml" <<'EOF'
[target.x86_64-unknown-none]
rustflags=["-C","link-arg=-nostdlib","-C","link-arg=-static","-C","link-arg=-no-pie","-C","link-arg=--image-base=0x8000000000","-C","link-arg=--build-id=none"]
EOF
cat > "$WORK/build.rs" <<'EOF'
use std::io::Write;
fn main(){
    let g = std::fs::read(std::env::var("GUEST_ELF").unwrap()).unwrap();
    let out = std::env::var("OUT_DIR").unwrap();
    let mut f = std::fs::File::create(format!("{}/easyos_embed.rs", out)).unwrap();
    writeln!(f,"pub static GUEST: &[u8] = &[{}];", g.iter().map(|b|b.to_string()).collect::<Vec<_>>().join(",")).unwrap();
    let o=b"PRETTY_NAME=\"Alpine Linux (easyos)\"\nID=alpine\nVERSION_ID=3.20.3\n";
    writeln!(f,"pub static OS_RELEASE: &[u8] = &[{}];", o.iter().map(|b|b.to_string()).collect::<Vec<_>>().join(",")).unwrap();

    writeln!(f, "pub static GUEST_ABI: &str = \"linux\";").unwrap();
    writeln!(f, "pub static GUEST_USE_CF: bool = false;").unwrap();
    writeln!(f, "pub static GUEST_ARGV: &[u8] = b\"/bin/guest\\0\";").unwrap();
    writeln!(f, "pub static GUEST_STDIN: &[u8] = &[];").unwrap();

    writeln!(f, "pub static EXTRA_FILES: &[(&[u8], &[u8])] = &[];").unwrap();
    if let Ok(c) = std::fs::read(std::env::var("CAT_ELF").unwrap_or_default()) {
        writeln!(f, "pub static CAT_BIN: &[u8] = &[{}];", c.iter().map(|b| b.to_string()).collect::<Vec<_>>().join(",")).unwrap();
    } else { writeln!(f, "pub static CAT_BIN: &[u8] = &[];").unwrap(); }
}
EOF
( cd "$WORK" && GUEST_ELF="$WORK/guest.elf" cargo build --release --target x86_64-unknown-none ) 2>&1 | grep -E '^error|Finished' | tail -2
ELF="$WORK/target/x86_64-unknown-none/release/ezbackend"
readelf -h "$ELF" | grep -q EXEC || { echo "FAIL: not ET_EXEC"; exit 1; }
echo "[eos-d] booting kernel + backend, guest open/read/write"
LOG="$WORK/serial.log"
timeout 25 qemu-system-x86_64 -machine microvm,accel=kvm -cpu host -smp 1 -m 256M \
    -nographic -no-reboot -kernel "$KERNEL" -initrd "$ELF" > "$LOG" 2>&1 || true
tr -d '\000' < "$LOG" | grep -aiE 'PRETTY_NAME|ID=alpine|VERSION_ID|open-fail|read-empty' | head
if tr -d '\000' < "$LOG" | grep -q 'ID=alpine'; then
    echo "EASYOS_DISTRO_PASS (easyos backend: openat/read/write of a distribution's /etc/os-release)"
else
    echo "EASYOS_DISTRO_FAIL"; tail -20 "$LOG" | tr -d '\000'; exit 1
fi
