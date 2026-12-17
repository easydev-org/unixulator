#!/usr/bin/env bash
# easyos-freebsd-abi.sh — run a FreeBSD-ABI guest on the easyos backend.
#
# The easyos no_std backend is ABI-parameterizable (Linuxulator::set_guest). This test
# builds the backend with the FreeBSD guest ABI and runs a freestanding guest that issues
# FreeBSD-numbered syscalls (open=5, read=3, write=4, exit=1) to read /etc/os-release.
# It proves the easyos backend's translation core serves a non-Linux ABI — the prerequisite
# for porting real BSD distributions onto easyos.
#
# Requires EASY_KERNEL (patched kernel with build/kernel.elf), EASYRT_DIR, a FreeBSD-ABI
# guest ELF (FB_GUEST, relinked >=0x8000000000), qemu-system-x86_64 + /dev/kvm.
set -eu
HERE="$(cd "$(dirname "$0")" && pwd)"; ROOT="$(cd "$HERE/.." && pwd)"
: "${EASY_KERNEL:?set EASY_KERNEL}"; : "${EASYRT_DIR:?set EASYRT_DIR}"
KERNEL="$EASY_KERNEL/build/kernel.elf"
WORK="${TMPDIR:-/tmp}/ux-easyos-fbabi"; rm -rf "$WORK"; mkdir -p "$WORK/src" "$WORK/.cargo"
if [ -z "${FB_GUEST:-}" ] || [ ! -f "${FB_GUEST:-}" ]; then
    # Build the freestanding FreeBSD-ABI guest from source (no prebuilt file needed).
    FB_GUEST="$WORK/fb_abi.elf"
    gcc -static -nostdlib -no-pie -O2 -fno-builtin -fno-stack-protector \
        -Wl,-Ttext-segment=0x8000000000 \
        -o "$FB_GUEST" "$HERE/easyos/fb_abi.c" 2>/dev/null || { echo "SKIP: gcc cannot build FB guest"; exit 0; }
fi
[ -f "$FB_GUEST" ] || { echo "SKIP: FB_GUEST not found"; exit 0; }
readelf -h "$FB_GUEST" | grep -q EXEC || { echo "FAIL: FB_GUEST not ET_EXEC"; exit 1; }

echo "[eos-fb] assembling FreeBSD-ABI easyos backend"
sed 's/unixulator::guest::linux::Linux/unixulator::guest::freebsd::FreeBsd/' \
    "$ROOT/src/backend/easyos_no_std.rs" > "$WORK/src/main.rs"
grep -q 'freebsd::FreeBsd' "$WORK/src/main.rs" || { echo "FAIL: guest ABI patch"; exit 1; }
cat > "$WORK/Cargo.toml" <<EOF
[package]
name="ezfb"
version="0.1.0"
edition="2021"
[[bin]]
name="ezfb"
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
    let o=b"PRETTY_NAME=\"FreeBSD (easyos)\"\nID=freebsd\nVERSION_ID=14.4\n";
    writeln!(f,"pub static OS_RELEASE: &[u8] = &[{}];", o.iter().map(|b|b.to_string()).collect::<Vec<_>>().join(",")).unwrap();

    writeln!(f, "pub static GUEST_ABI: &str = \"freebsd\";").unwrap();
    writeln!(f, "pub static GUEST_USE_CF: bool = true;").unwrap();
    writeln!(f, "pub static GUEST_ARGV: &[u8] = b\"/bin/guest\\0\";").unwrap();
    writeln!(f, "pub static GUEST_STDIN: &[u8] = &[];").unwrap();

    writeln!(f, "pub static EXTRA_FILES: &[(&[u8], &[u8])] = &[];").unwrap();
    if let Ok(c) = std::fs::read(std::env::var("CAT_ELF").unwrap_or_default()) {
        writeln!(f, "pub static CAT_BIN: &[u8] = &[{}];", c.iter().map(|b| b.to_string()).collect::<Vec<_>>().join(",")).unwrap();
    } else { writeln!(f, "pub static CAT_BIN: &[u8] = &[];").unwrap(); }
}
EOF
( cd "$WORK" && GUEST_ELF="$FB_GUEST" cargo build --release --target x86_64-unknown-none ) 2>&1 | grep -E '^error|Finished' | tail -2
ELF="$WORK/target/x86_64-unknown-none/release/ezfb"
LOG="$WORK/serial.log"
echo "[eos-fb] booting kernel + FreeBSD-ABI backend, guest open/read/write via FreeBSD ABI"
timeout 25 qemu-system-x86_64 -machine microvm,accel=kvm -cpu host -smp 1 -m 256M \
    -nographic -no-reboot -kernel "$KERNEL" -initrd "$ELF" > "$LOG" 2>&1 || true
tr -d '\000' < "$LOG" | grep -aiE 'PRETTY|ID=freebsd|VERSION|fb-open-fail|fb-read-empty' | head
if tr -d '\000' < "$LOG" | grep -q 'ID=freebsd'; then
    echo "EASYOS_FREEBSD_ABI_PASS (FreeBSD-ABI guest open/read/write on the easyos backend)"
else
    echo "EASYOS_FREEBSD_ABI_FAIL"; tail -20 "$LOG" | tr -d '\000'; exit 1
fi
