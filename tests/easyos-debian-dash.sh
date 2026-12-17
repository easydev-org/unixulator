#!/usr/bin/env bash
# easyos-debian-dash.sh — run a REAL Debian trixie dynamic userspace on easyos:
# the supervisor embeds Debian's ld-linux-x86-64.so.2 (ET_DYN, no PT_INTERP, so the
# easyos kernel's ELF loader accepts it), /bin/dash and libc.so.6 in its in-memory
# rootfs. The kernel loads ld.so at USER_BASE; ld.so opens /bin/dash + libc.so.6 via
# the supervisor (openat/read/mmap -> SYS_SUP_MMAP + SyscallFill from the rootfs),
# resolves symbols, and runs `dash -c 'echo ...; cat /etc/os-release'`.
#
# Exercises on easyos: ET_DYN loader + initial auxv, file-backed mmap fill
# (Action::SyscallFill), mprotect/brk, openat/newfstatat(AT_EMPTY_PATH), dynamic
# linking with Debian's own glibc, and the shared translate core.
#
# Requires: EASY_KERNEL (reconciled kernel), EASYRT_DIR, DEB_ROOTFS (Debian rootfs
# dir, default /tmp/debroot/rootfs), qemu+KVM.
set -eu
HERE="$(cd "$(dirname "$0")" && pwd)"; ROOT="$(cd "$HERE/.." && pwd)"
: "${EASY_KERNEL:?set EASY_KERNEL}"; : "${EASYRT_DIR:?set EASYRT_DIR}"
DEB_ROOTFS="${DEB_ROOTFS:-/tmp/debtrixie/rootfs}"
KERNEL="$EASY_KERNEL/build/kernel.elf"
WORK="${TMPDIR:-/tmp}/ux-easyos-debdash"; rm -rf "$WORK"; mkdir -p "$WORK/src" "$WORK/.cargo"
if [ ! -f "$DEB_ROOTFS/bin/dash" ] || [ ! -f "$DEB_ROOTFS/lib/x86_64-linux-gnu/libc.so.6" ]; then
    echo "[eos-deb] pulling Debian trixie-slim rootfs from Docker Hub"
    python3 "$ROOT/tools/pull-debian-rootfs.py" "$DEB_ROOTFS" trixie-slim || { echo "SKIP: cannot pull Debian rootfs"; exit 0; }
fi
DASH="$DEB_ROOTFS/bin/dash"
CAT="$DEB_ROOTFS/bin/cat"
LIBC="$DEB_ROOTFS/lib/x86_64-linux-gnu/libc.so.6"
LDSO="$DEB_ROOTFS/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2"
for f in "$DASH" "$CAT" "$LIBC" "$LDSO"; do [ -f "$f" ] || { echo "SKIP: missing $f"; exit 0; }; done

echo "[eos-deb] assembling easyos backend with Debian ld.so + dash + libc"
cp "$ROOT/src/backend/easyos_no_std.rs" "$WORK/src/main.rs"
cat > "$WORK/Cargo.toml" <<CEOF
[package]
name="ezdebdash"
version="0.1.0"
edition="2021"
[[bin]]
name="ezdebdash"
path="src/main.rs"
[dependencies]
easyrt={path="$EASYRT_DIR"}
unixulator={path="$ROOT",default-features=false}
smoltcp = { git = "https://github.com/smoltcp-rs/smoltcp.git", tag = "v0.11.0", default-features = false, features = ["medium-ethernet","proto-ipv4","socket-tcp","socket-udp","socket-icmp"] }
[profile.release]
opt-level=2
CEOF
cat > "$WORK/.cargo/config.toml" <<'CEOF'
[target.x86_64-unknown-none]
rustflags=["-C","link-arg=-nostdlib","-C","link-arg=-static","-C","link-arg=-no-pie","-C","link-arg=--image-base=0x8000000000","-C","link-arg=--build-id=none"]
CEOF
cat > "$WORK/build.rs" <<'CEOF'
use std::io::Write;
fn emit(f: &mut std::fs::File, name: &str, bytes: &[u8]) {
    writeln!(f, "pub static {}: &[u8] = &[{}];", name, bytes.iter().map(|b| b.to_string()).collect::<Vec<_>>().join(",")).unwrap();
}
fn main(){
    let out = std::env::var("OUT_DIR").unwrap();
    let mut f = std::fs::File::create(format!("{}/easyos_embed.rs", out)).unwrap();
    let dash = std::fs::read(std::env::var("DASH_ELF").unwrap()).unwrap();
    let libc = std::fs::read(std::env::var("LIBC_SO").unwrap()).unwrap();
    let ldso = std::fs::read(std::env::var("LD_SO").unwrap()).unwrap();
    // Guest image = Debian ld.so (ET_DYN, no PT_INTERP).
    emit(&mut f, "GUEST", &ldso);
    let osr = b"PRETTY_NAME=\"Debian GNU/Linux 13 (trixie)\"\nID=debian\nVERSION_ID=\"13\"\n";
    emit(&mut f, "OS_RELEASE", osr);
    writeln!(f, "pub static GUEST_ABI: &str = \"linux\";").unwrap();
    writeln!(f, "pub static GUEST_USE_CF: bool = false;").unwrap();
    // argv: ld.so --library-path /lib/x86_64-linux-gnu /bin/dash -c "echo ...; cat /etc/os-release"
    let argv = b"/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2\0--library-path\0/lib/x86_64-linux-gnu\0/bin/dash\0-c\0echo DEBIAN-ON-EASYOS; cat /etc/os-release\0";
    writeln!(f, "pub static GUEST_ARGV: &[u8] = &[{}];", argv.iter().map(|b| b.to_string()).collect::<Vec<_>>().join(",")).unwrap();
    writeln!(f, "pub static GUEST_STDIN: &[u8] = &[];").unwrap();
    writeln!(f, "pub static CAT_BIN: &[u8] = &[];").unwrap();
    // Rootfs extra files: dash + libc + ld.so at their Debian paths.
    let cat = std::fs::read(std::env::var("CAT_ELF").unwrap()).unwrap();
    let dashp = b"/bin/dash";
    let catp = b"/bin/cat";
    let libcp = b"/lib/x86_64-linux-gnu/libc.so.6";
    let ldsop = b"/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2";
    let fmt = |p: &[u8], d: &[u8]| format!("(&[{}], &[{}])",
        p.iter().map(|b| b.to_string()).collect::<Vec<_>>().join(","),
        d.iter().map(|b| b.to_string()).collect::<Vec<_>>().join(","));
    writeln!(f, "pub static EXTRA_FILES: &[(&[u8], &[u8])] = &[{}, {}, {}, {}];",
        fmt(dashp, &dash), fmt(catp, &cat), fmt(libcp, &libc), fmt(ldsop, &ldso)).unwrap();
}
CEOF
( cd "$WORK" && export PATH="$HOME/.cargo/bin:$PATH" DASH_ELF="$DASH" CAT_ELF="$CAT" LIBC_SO="$LIBC" LD_SO="$LDSO"; cargo build --release --target x86_64-unknown-none ) 2>&1 | grep -E '^error|Finished' | tail -2
ELF="$WORK/target/x86_64-unknown-none/release/ezdebdash"
[ -f "$ELF" ] || { echo "FAIL: build"; exit 1; }
echo "[eos-deb] booting kernel + backend: Debian ld.so -> dash -c 'echo ...; cat /etc/os-release'"
LOG="$WORK/serial.log"
timeout 40 qemu-system-x86_64 -machine microvm,accel=kvm -cpu host -smp 1 -m 512M \
    -nographic -no-reboot -kernel "$KERNEL" -initrd "$ELF" > "$LOG" 2>&1 || true
tr -d '\000' < "$LOG" | grep -aiE 'DEBIAN-ON-EASYOS|PRETTY_NAME|ID=debian|VERSION_ID|error while|#PF|#GP' | head
if tr -d '\000' < "$LOG" | grep -q 'DEBIAN-ON-EASYOS' && tr -d '\000' < "$LOG" | grep -q 'PRETTY_NAME="Debian GNU/Linux 13 (trixie)"'; then
    echo "EASYOS_DEBIAN_DASH_PASS (real Debian dynamic dash + glibc on the easyos backend)"
else
    echo "EASYOS_DEBIAN_DASH_FAIL"; exit 1
fi
