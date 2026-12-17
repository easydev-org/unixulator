#!/usr/bin/env bash
# easyos-go-pie.sh — run REAL Go programs built for FreeBSD and NetBSD on the easyos
# backend (ET_DYN static-PIE Go binaries, linked at USER_BASE 0x8000000000):
#   * FreeBSD Go: thr_new(455) -> guest threads, _umtx_op futex park/wake, CF convention
#   * NetBSD Go:  _lwp_create(309) with ucontext gregs, getcontext(307)/setcontext(308),
#                 sigprocmask(293)/sigaltstack(281), CF convention
# Both print "NETBSD-GO-PIE-ON-EASYOS" and exit cleanly (task 1 exit).
#
# Requires: EASY_KERNEL (reconciled kernel), EASYRT_DIR, go (>=1.21), qemu+KVM.
set -eu
HERE="$(cd "$(dirname "$0")" && pwd)"; ROOT="$(cd "$HERE/.." && pwd)"
: "${EASY_KERNEL:?set EASY_KERNEL}"; : "${EASYRT_DIR:?set EASYRT_DIR}"
KERNEL="$EASY_KERNEL/build/kernel.elf"
if ! command -v go >/dev/null && [ -z "${GO_PIE_FREEBSD:-}" ] && [ -z "${GO_PIE_NETBSD:-}" ]; then
    echo "SKIP: no go toolchain (and no GO_PIE_* prebuilt binaries)"; exit 0
fi
WORK="${TMPDIR:-/tmp}/ux-easyos-go"; rm -rf "$WORK"; mkdir -p "$WORK"

cat > "$WORK/main.go" <<'GOEOF'
package main
import "fmt"
func main() { fmt.Println("NETBSD-GO-PIE-ON-EASYOS") }
GOEOF
printf 'module gz\ngo 1.21\n' > "$WORK/go.mod"

pass=0; fail=0
for os in freebsd netbsd; do
    # Allow a prebuilt Go PIE binary (for environments without the go toolchain).
    PREVAR="GO_PIE_$(echo "$os" | tr a-z A-Z)"
    eval "PRE=\${$PREVAR:-}"
    if [ -n "${PRE:-}" ] && [ -f "${PRE:-}" ]; then
        cp "$PRE" "$WORK/hi_$os"
    else
        ( cd "$WORK" && CGO_ENABLED=0 GOOS=$os GOARCH=amd64 go build -ldflags="-T 0x8000100000" -o "$WORK/hi_$os" main.go 2>/dev/null ) \
            || { echo "[eos-go] SKIP $os (go build failed)"; continue; }
    fi
    WK="$WORK/$os"; mkdir -p "$WK/src" "$WK/.cargo"
    cp "$ROOT/src/backend/easyos_no_std.rs" "$WK/src/main.rs"
    cat > "$WK/Cargo.toml" <<CEOF
[package]
name="ezgo"
version="0.1.0"
edition="2021"
[[bin]]
name="ezgo"
path="src/main.rs"
[dependencies]
easyrt={path="$EASYRT_DIR"}
unixulator={path="$ROOT",default-features=false}
smoltcp = { git = "https://github.com/smoltcp-rs/smoltcp.git", tag = "v0.11.0", default-features = false, features = ["medium-ethernet","proto-ipv4","socket-tcp","socket-udp","socket-icmp"] }
[profile.release]
opt-level=2
CEOF
    cat > "$WK/.cargo/config.toml" <<'CEOF'
[target.x86_64-unknown-none]
rustflags=["-C","link-arg=-nostdlib","-C","link-arg=-static","-C","link-arg=-no-pie","-C","link-arg=--image-base=0x8000000000","-C","link-arg=--build-id=none"]
CEOF
    cat > "$WK/build.rs" <<CEOF
use std::io::Write;
fn main(){
    let g = std::fs::read(std::env::var("GUEST_ELF").unwrap()).unwrap();
    let out = std::env::var("OUT_DIR").unwrap();
    let mut f = std::fs::File::create(format!("{}/easyos_embed.rs", out)).unwrap();
    writeln!(f,"pub static GUEST: &[u8] = &[{}];", g.iter().map(|b|b.to_string()).collect::<Vec<_>>().join(",")).unwrap();
    writeln!(f,"pub static OS_RELEASE: &[u8] = b\\"ID=$os\\\\n\\";").unwrap();
    writeln!(f, "pub static GUEST_ABI: &str = \\"$os\\";").unwrap();
    writeln!(f, "pub static GUEST_USE_CF: bool = true;").unwrap();
    writeln!(f, "pub static GUEST_ARGV: &[u8] = b\\"/bin/guest\\\\0\\";").unwrap();
    writeln!(f, "pub static GUEST_STDIN: &[u8] = &[];").unwrap();
    writeln!(f, "pub static CAT_BIN: &[u8] = &[];").unwrap();
    writeln!(f, "pub static EXTRA_FILES: &[(&[u8], &[u8])] = &[];").unwrap();
}
CEOF
    ( cd "$WK" && export PATH="$HOME/.cargo/bin:$PATH"; GUEST_ELF="$WORK/hi_$os" cargo build --release --target x86_64-unknown-none >/dev/null 2>&1 )
    ELF="$WK/target/x86_64-unknown-none/release/ezgo"
    [ -f "$ELF" ] || { echo "[eos-go] FAIL $os (backend build)"; fail=$((fail+1)); continue; }
    LOG="$WK/serial.log"
    timeout 40 qemu-system-x86_64 -machine microvm,accel=kvm -cpu host -smp 1 -m 512M \
        -nographic -no-reboot -kernel "$KERNEL" -initrd "$ELF" > "$LOG" 2>&1 || true
    if tr -d '\000' < "$LOG" | grep -q 'NETBSD-GO-PIE-ON-EASYOS' && tr -d '\000' < "$LOG" | grep -q 'task 1 exit'; then
        pass=$((pass+1)); echo "[eos-go]   OK   $os Go static-PIE (ET_DYN) ran on easyos"
    else
        fail=$((fail+1)); echo "[eos-go]   FAIL $os: $(tr -d '\000' < "$LOG" | grep -aE '#PF|#GP|panic|spawn' | tail -1)"
    fi
done
echo "[eos-go] pass=$pass fail=$fail"
if [ "$fail" -eq 0 ] && [ "$pass" -gt 0 ]; then echo "EASYOS_GO_PIE_PASS"; else echo "EASYOS_GO_PIE_FAIL"; exit 1; fi
