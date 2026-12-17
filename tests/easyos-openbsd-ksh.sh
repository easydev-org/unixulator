#!/usr/bin/env bash
# easyos-openbsd-ksh.sh — run the REAL OpenBSD /bin/ksh on the easyos backend,
# including an external command (/bin/cat /etc/os-release): ksh parses argv, forks,
# execve()s the embedded /bin/cat, and the cat image prints the distribution file.
#
# Exercises the whole chain on easyos: static-PIE ET_DYN loading at USER_BASE,
# argv via SYS_SET_BOOT_ARGV(139), fork via SYS_SUP_FORK(138) (address-space clone +
# full TrapFrame restore), execve via SYS_SUP_FORK path + kill caller, multi-tid
# servicing, and the OpenBSD syscall table (stat=38/access=33/execve=59).
#
# Requires: EASY_KERNEL (reconciled kernel: main + SUP_MMAP/SETFS/THREAD/FORK/
# SET_BOOT_ARGV + issue #5/#6), EASYRT_DIR, OBSD_KSH, OBSD_CAT, qemu+KVM.
set -eu
HERE="$(cd "$(dirname "$0")" && pwd)"; ROOT="$(cd "$HERE/.." && pwd)"
: "${EASY_KERNEL:?set EASY_KERNEL}"; : "${EASYRT_DIR:?set EASYRT_DIR}"
KERNEL="$EASY_KERNEL/build/kernel.elf"
WORK="${TMPDIR:-/tmp}/ux-easyos-ksh"; rm -rf "$WORK"; mkdir -p "$WORK/src" "$WORK/.cargo"
if [ -z "${OBSD_KSH:-}" ] || [ ! -f "${OBSD_KSH:-}" ] || [ -z "${OBSD_CAT:-}" ] || [ ! -f "${OBSD_CAT:-}" ]; then
    # Fetch the real OpenBSD 7.8 base (cached) and extract /bin/ksh + /bin/cat.
    BASE="${TMPDIR:-/tmp}/ux-easyos-obsd-base78.tgz"
    if [ ! -s "$BASE" ]; then
        url="https://cdn.openbsd.org/pub/OpenBSD/7.8/amd64/base78.tgz"
        ( curl -fsSL "$url" -o "$BASE" || wget -qO "$BASE" "$url" ) 2>/dev/null || true
    fi
    [ -s "$BASE" ] || { echo "SKIP: cannot fetch OpenBSD base (no network)"; exit 0; }
    RF="$WORK/obsd-root"; mkdir -p "$RF"
    tar xzf "$BASE" -C "$RF" ./bin/ksh ./bin/cat 2>/dev/null || true
    OBSD_KSH="${OBSD_KSH:-$RF/bin/ksh}"
    OBSD_CAT="${OBSD_CAT:-$RF/bin/cat}"
fi
[ -f "$OBSD_KSH" ] || { echo "SKIP: OBSD_KSH not found"; exit 0; }
[ -f "$OBSD_CAT" ] || { echo "SKIP: OBSD_CAT not found"; exit 0; }

echo "[eos-ksh] assembling OpenBSD easyos backend (ksh + external /bin/cat)"
cp "$ROOT/src/backend/easyos_no_std.rs" "$WORK/src/main.rs"
cat > "$WORK/Cargo.toml" <<'CEOF'
[package]
name="ezksh"
version="0.1.0"
edition="2021"
[[bin]]
name="ezksh"
path="src/main.rs"
[dependencies]
easyrt={path="__EASYRT__"}
unixulator={path="__ROOT__",default-features=false}
smoltcp = { git = "https://github.com/smoltcp-rs/smoltcp.git", tag = "v0.11.0", default-features = false, features = ["medium-ethernet","proto-ipv4","socket-tcp","socket-udp","socket-icmp"] }
[profile.release]
opt-level=2
CEOF
sed -i "s|__EASYRT__|$EASYRT_DIR|; s|__ROOT__|$ROOT|" "$WORK/Cargo.toml"
cat > "$WORK/.cargo/config.toml" <<'CEOF'
[target.x86_64-unknown-none]
rustflags=["-C","link-arg=-nostdlib","-C","link-arg=-static","-C","link-arg=-no-pie","-C","link-arg=--image-base=0x8000000000","-C","link-arg=--build-id=none"]
CEOF
cat > "$WORK/build.rs" <<'CEOF'
use std::io::Write;
fn main(){
    let g = std::fs::read(std::env::var("GUEST_ELF").unwrap()).unwrap();
    let out = std::env::var("OUT_DIR").unwrap();
    let mut f = std::fs::File::create(format!("{}/easyos_embed.rs", out)).unwrap();
    writeln!(f,"pub static GUEST: &[u8] = &[{}];", g.iter().map(|b|b.to_string()).collect::<Vec<_>>().join(",")).unwrap();
    let o=b"PRETTY_NAME=\"OpenBSD (easyos)\"\nID=openbsd\nVERSION_ID=7.6\n";
    writeln!(f,"pub static OS_RELEASE: &[u8] = &[{}];", o.iter().map(|b|b.to_string()).collect::<Vec<_>>().join(",")).unwrap();
    writeln!(f, "pub static GUEST_ABI: &str = \"openbsd\";").unwrap();
    writeln!(f, "pub static GUEST_USE_CF: bool = false;").unwrap();
    writeln!(f, "pub static GUEST_ARGV: &[u8] = b\"/bin/ksh\\0-c\\0/bin/cat /etc/os-release\\0\";").unwrap();
    writeln!(f, "pub static GUEST_STDIN: &[u8] = &[];").unwrap();
    writeln!(f, "pub static EXTRA_FILES: &[(&[u8], &[u8])] = &[];").unwrap();
    if let Ok(c) = std::fs::read(std::env::var("CAT_ELF").unwrap_or_default()) {
        writeln!(f, "pub static CAT_BIN: &[u8] = &[{}];", c.iter().map(|b| b.to_string()).collect::<Vec<_>>().join(",")).unwrap();
    } else { writeln!(f, "pub static CAT_BIN: &[u8] = &[];").unwrap(); }
}
CEOF
( cd "$WORK" && GUEST_ELF="$OBSD_KSH" CAT_ELF="$OBSD_CAT" cargo build --release --target x86_64-unknown-none ) 2>&1 | grep -E '^error|Finished' | tail -2
ELF="$WORK/target/x86_64-unknown-none/release/ezksh"
readelf -h "$ELF" | grep -q EXEC || { echo "FAIL: not ET_EXEC"; exit 1; }
echo "[eos-ksh] booting kernel + backend: ksh -c '/bin/cat /etc/os-release'"
LOG="$WORK/serial.log"
timeout 30 qemu-system-x86_64 -machine microvm,accel=kvm -cpu host -smp 1 -m 256M \
    -nographic -no-reboot -kernel "$KERNEL" -initrd "$ELF" > "$LOG" 2>&1 || true
tr -d '\000' < "$LOG" | grep -aiE 'PRETTY_NAME|ID=openbsd|VERSION_ID|cannot execute|unknown option|#PF' | head
if tr -d '\000' < "$LOG" | grep -q 'ID=openbsd' && tr -d '\000' < "$LOG" | grep -q 'PRETTY_NAME="OpenBSD (easyos)"'; then
    echo "EASYOS_OPENBSD_KSH_PASS (real OpenBSD ksh fork+exec /bin/cat on the easyos backend)"
else
    echo "EASYOS_OPENBSD_KSH_FAIL"; exit 1
fi
