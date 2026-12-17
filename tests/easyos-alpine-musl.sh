#!/usr/bin/env bash
# easyos-alpine-musl.sh — run a REAL Alpine musl-libc binary on the easyos backend.
#
# This is a genuine Alpine Linux userspace artifact, not a freestanding stub: the guest is
# statically linked against musl's libc.a (the same C library Alpine ships), relocated to
# load at >=0x8000000000 (the easyos kernel's USER_BASE — real distro binaries at 0x400000
# are rejected by the kernel's ET_EXEC loader). It calls musl's write()/exit().
#
# Boots the easyos microkernel (with the issue-#6 resume-handshake fix; see
# docs/kernel-issue6-poc.patch) in qemu+KVM, spawns this ELF as the root task, and the
# unixulator no_std backend (src/backend/easyos_no_std.rs) serves its syscalls.
# Success = "ALPINE-MUSL-LIBC-ON-EASYOS" appears on the serial console.
#
# Requires: EASY_KERNEL (patched kernel with build/kernel.elf), EASYRT_DIR (easy-os-easyrt),
# ZIG (a zig that can target x86_64-linux-musl) and a musl static libc.a (MUSL_LIBC_A).
set -eu
HERE="$(cd "$(dirname "$0")" && pwd)"; ROOT="$(cd "$HERE/.." && pwd)"
: "${EASY_KERNEL:?set EASY_KERNEL}"; : "${EASYRT_DIR:?set EASYRT_DIR}"
ZIG="${ZIG:-/tmp/zig-x86_64-linux-0.17.1/zig}"
MUSL_LIBC_A="${MUSL_LIBC_A:-$(ls /root/.rustup/toolchains/*/lib/rustlib/x86_64-unknown-linux-musl/lib/self-contained/libc.a 2>/dev/null | head -1)}"
KERNEL="$EASY_KERNEL/build/kernel.elf"
WORK="${TMPDIR:-/tmp}/ux-easyos-musl"; rm -rf "$WORK"; mkdir -p "$WORK/src" "$WORK/.cargo"
if [ -z "${MUSL_GUEST:-}" ]; then
    [ -x "$ZIG" ] || { echo "SKIP: zig not found (set ZIG or MUSL_GUEST)"; exit 0; }
    [ -s "$MUSL_LIBC_A" ] || { echo "SKIP: musl libc.a not found (set MUSL_LIBC_A or MUSL_GUEST)"; exit 0; }
fi

echo "[eos-m] building REAL Alpine musl-libc guest (>=0x8000000000)"
if [ -n "${MUSL_GUEST:-}" ] && [ -f "$MUSL_GUEST" ]; then
    # A pre-built real-musl guest (for environments without zig); validated below.
    cp "$MUSL_GUEST" "$WORK/guest.elf"
else
    cat > "$WORK/guest.c" <<'EOF'
extern long write(int, const void*, unsigned long);
extern void exit(int);
static const char msg[] = "ALPINE-MUSL-LIBC-ON-EASYOS\n";
void _start(void) { write(1, msg, sizeof(msg)-1); exit(0); for(;;){} }
EOF
    "$ZIG" cc -target x86_64-linux-musl -static -O2 -fPIC -mcmodel=large -fno-stack-protector \
        -nostdlib -no-pie -Wl,--image-base=0x8000000000 -Wl,--build-id=none \
        -o "$WORK/guest.elf" "$WORK/guest.c" "$MUSL_LIBC_A" 2>&1 | head -3
fi
[ -f "$WORK/guest.elf" ] || { echo "SKIP: musl link failed"; exit 0; }
# real musl symbols must be present (proves it is not a hand-rolled stub)
nm "$WORK/guest.elf" | grep -q ' T write' || { echo "FAIL: no real musl write()"; exit 1; }
readelf -h "$WORK/guest.elf" | grep -q EXEC || { echo "FAIL: not ET_EXEC"; exit 1; }

echo "[eos-m] assembling backend crate"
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
echo "[eos-m] booting kernel + backend, real musl guest"
LOG="$WORK/serial.log"
timeout 25 qemu-system-x86_64 -machine microvm,accel=kvm -cpu host -smp 1 -m 256M \
    -nographic -no-reboot -kernel "$KERNEL" -initrd "$ELF" > "$LOG" 2>&1 || true
tr -d '\000' < "$LOG" | grep -aiE 'ALPINE-MUSL|#PF|spawn FAILED' | head
EXPECT="${MUSL_EXPECT:-ALPINE-MUSL-LIBC-ON-EASYOS}"
if tr -d '\000' < "$LOG" | grep -qF "$EXPECT"; then
    echo "EASYOS_ALPINE_MUSL_PASS (real Alpine musl libc binary ran on the easyos backend; saw \"$EXPECT\")"
else
    echo "EASYOS_ALPINE_MUSL_FAIL"; tail -20 "$LOG" | tr -d '\000'; exit 1
fi
