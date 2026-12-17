#!/usr/bin/env bash
# easyos-backend.sh — build the no_std easyos backend (the same translate core as
# base-linux) and boot it as the easyos kernel's root task in qemu, proving a guest
# program's syscalls are delegated, translated, and its output served.
#
# Requires (environment must provide):
#   EASY_KERNEL   a built easy-os-kernel checkout (build/kernel.elf) with syscall
#                 delegation (unix_* / SUP_* + x86 UNIX_PC_IDX=17)
#   EASYRT_DIR    the easy-os-easyrt crate (path dependency)
#   qemu-system-x86_64 with /dev/kvm
# This exercises the easyos BACKEND (not base-linux); success = the guest's
# "HELLO-FROM-EASYOS-GUEST" appears on the kernel serial console.
set -eu
HERE="$(cd "$(dirname "$0")" && pwd)"; ROOT="$(cd "$HERE/.." && pwd)"
: "${EASY_KERNEL:?set EASY_KERNEL to the easy-os-kernel checkout}"
: "${EASYRT_DIR:?set EASYRT_DIR to the easy-os-easyrt crate}"
KERNEL="$EASY_KERNEL/build/kernel.elf"
WORK="${TMPDIR:-/tmp}/ux-easyos-backend"; rm -rf "$WORK"; mkdir -p "$WORK/src" "$WORK/.cargo"

echo "[eos] building guest (Linux ABI, write+exit, base 0x8000000000)"
cat > "$WORK/guest.c" <<'EOF'
static long sys(long n,long a,long b,long c,long d,long e,long f){
  long r; register long r10 __asm__("r10")=d; register long r8 __asm__("r8")=e; register long r9 __asm__("r9")=f;
  __asm__ volatile("syscall":"=a"(r):"a"(n),"D"(a),"S"(b),"d"(c),"r"(r10),"r"(r8),"r"(r9):"rcx","r11","memory");
  return r;
}
void _start(){
  const char*m="HELLO-FROM-EASYOS-GUEST\n"; long n=0; while(m[n])n++;
  sys(1,1,(long)m,n,0,0,0); sys(60,0,0,0,0,0,0); for(;;){}
}
EOF
gcc -static -nostdlib -no-pie -O2 -fno-builtin -Wl,-Ttext-segment=0x8000000000 \
    -o "$WORK/guest.elf" "$WORK/guest.c"

echo "[eos] assembling the backend crate"
cp "$ROOT/src/backend/easyos_no_std.rs" "$WORK/src/main.rs"
cat > "$WORK/Cargo.toml" <<EOF
[package]
name = "ezbackend"
version = "0.1.0"
edition = "2021"
[[bin]]
name = "ezbackend"
path = "src/main.rs"
[dependencies]
easyrt = { path = "$EASYRT_DIR" }
unixulator = { path = "$ROOT", default-features = false }
smoltcp = { git = "https://github.com/smoltcp-rs/smoltcp.git", tag = "v0.11.0", default-features = false, features = ["medium-ethernet","proto-ipv4","socket-tcp","socket-udp","socket-icmp"] }
[profile.release]
opt-level = 2
EOF
cat > "$WORK/.cargo/config.toml" <<'EOF'
[target.x86_64-unknown-none]
rustflags = ["-C","link-arg=-nostdlib","-C","link-arg=-static","-C","link-arg=-no-pie","-C","link-arg=--image-base=0x8000000000","-C","link-arg=--build-id=none"]
EOF
cat > "$WORK/build.rs" <<'EOF'
use std::io::Write;
fn main(){
    let guest = std::fs::read(std::env::var("GUEST_ELF").unwrap()).unwrap();
    let out = std::env::var("OUT_DIR").unwrap();
    let mut f = std::fs::File::create(format!("{}/easyos_embed.rs", out)).unwrap();
    writeln!(f, "pub static GUEST: &[u8] = &[{}];", guest.iter().map(|b| b.to_string()).collect::<Vec<_>>().join(",")).unwrap();
    let osr = b"PRETTY_NAME=\"Alpine Linux (easyos)\"\nID=alpine\nVERSION_ID=3.20.3\n";
    writeln!(f, "pub static OS_RELEASE: &[u8] = &[{}];", osr.iter().map(|b| b.to_string()).collect::<Vec<_>>().join(",")).unwrap();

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

echo "[eos] building the no_std backend"
( cd "$WORK" && GUEST_ELF="$WORK/guest.elf" cargo build --release --target x86_64-unknown-none )
ELF="$WORK/target/x86_64-unknown-none/release/ezbackend"
readelf -h "$ELF" | grep -q EXEC || { echo "FAIL: backend is not ET_EXEC"; exit 1; }

echo "[eos] booting kernel + backend as root task"
LOG="$WORK/serial.log"
timeout 25 qemu-system-x86_64 -machine microvm,accel=kvm -cpu host -smp 1 -m 256M \
    -nographic -no-reboot -kernel "$KERNEL" -initrd "$ELF" > "$LOG" 2>&1 || true
tr -d '\000' < "$LOG" | grep -aiE 'HELLO-FROM-EASYOS-GUEST|\[ez\]' | head

if tr -d '\000' < "$LOG" | grep -q 'HELLO-FROM-EASYOS-GUEST'; then
    echo "EASYOS_BACKEND_PASS (guest syscalls delegated + translated + output served in easyos)"
else
    echo "EASYOS_BACKEND_FAIL"; tail -20 "$LOG" | tr -d '\000'; exit 1
fi
