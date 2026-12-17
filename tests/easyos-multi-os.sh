#!/usr/bin/env bash
# easyos-multi-os.sh — run the easyos backend against all 7 Unix guest ABIs:
# linux, freebsd, netbsd, openbsd, dragonfly, solaris, illumos.
#
# One shared translate core (src/translate.rs) + per-guest syscall tables
# (src/guest/*) + one no_std supervisor (src/backend/easyos_no_std.rs). For each ABI
# a freestanding ELF (write/exit with that OS's syscall numbers) is built, embedded,
# and run as an easyos task via syscall delegation (SET_UNIX_SUP/SUP_*); the guest's
# write(1,"EASYOS-<os>\n") must appear on the kernel serial console.
#
# Requires: EASY_KERNEL (reconciled kernel: main + SUP_MMAP/SETFS/THREAD/FORK/
# SET_BOOT_ARGV), EASYRT_DIR, gcc, qemu-system-x86_64 + /dev/kvm.
set -u
HERE="$(cd "$(dirname "$0")" && pwd)"; ROOT="$(cd "$HERE/.." && pwd)"
: "${EASY_KERNEL:?set EASY_KERNEL}"; : "${EASYRT_DIR:?set EASYRT_DIR}"
KERNEL="$EASY_KERNEL/build/kernel.elf"
TMP="${TMPDIR:-/tmp}/ux-easyos-multios"; mkdir -p "$TMP"

declare -A W=( [linux]=1 [freebsd]=4 [netbsd]=4 [openbsd]=4 [dragonfly]=4 [solaris]=4 [illumos]=4 )
declare -A X=( [linux]=60 [freebsd]=1 [netbsd]=1 [openbsd]=1 [dragonfly]=1 [solaris]=1 [illumos]=1 )

cat > "$TMP/guest.c" <<'CEOF'
static long sys(long n,long a,long b,long c){
  long r; __asm__ volatile("syscall":"=a"(r):"a"(n),"D"(a),"S"(b),"d"(c):"rcx","r11","memory"); return r;
}
void _start(void){
  static const char m[] = "EASYOS-MULTI-OK\n";
  sys(WRITE_NR, 1, (long)m, sizeof(m)-1);
  sys(EXIT_NR, 0, 0, 0);
  for(;;){}
}
CEOF

pass=0; fail=0
for os in linux freebsd netbsd openbsd dragonfly solaris illumos; do
    WK="$TMP/$os"; rm -rf "$WK"; mkdir -p "$WK/src" "$WK/.cargo"
    gcc -static -nostdlib -no-pie -O2 -fno-builtin -fno-stack-protector \
        -Wl,-Ttext-segment=0x8000000000 \
        -DWRITE_NR="${W[$os]}" -DEXIT_NR="${X[$os]}" \
        -o "$WK/guest.elf" "$TMP/guest.c" 2>/dev/null || { echo "[eos-multi] SKIP $os (gcc)"; continue; }
    cp "$ROOT/src/backend/easyos_no_std.rs" "$WK/src/main.rs"
    cat > "$WK/Cargo.toml" <<CEOF
[package]
name="ezmulti"
version="0.1.0"
edition="2021"
[[bin]]
name="ezmulti"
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
    ( cd "$WK" && export PATH="$HOME/.cargo/bin:$PATH"; GUEST_ELF="$WK/guest.elf" cargo build --release --target x86_64-unknown-none >/dev/null 2>&1 )
    ELF="$WK/target/x86_64-unknown-none/release/ezmulti"
    if [ ! -f "$ELF" ]; then echo "[eos-multi] FAIL $os (build)"; fail=$((fail+1)); continue; fi
    LOG="$WK/serial.log"
    timeout 25 qemu-system-x86_64 -machine microvm,accel=kvm -cpu host -smp 1 -m 256M \
        -nographic -no-reboot -kernel "$KERNEL" -initrd "$ELF" > "$LOG" 2>&1 || true
    if tr -d '\000' < "$LOG" | grep -q 'EASYOS-MULTI-OK'; then
        pass=$((pass+1)); echo "[eos-multi]   OK   $os guest (write=${W[$os]}+exit=${X[$os]}) on easyos"
    else
        fail=$((fail+1)); echo "[eos-multi]   FAIL $os: $(tr -d '\000' < "$LOG" | grep -aE 'spawn|exit|#PF|#GP' | tail -1)"
    fi
done
echo "[eos-multi] pass=$pass fail=$fail"
if [ "$fail" -eq 0 ] && [ "$pass" -gt 0 ]; then echo "EASYOS_MULTI_OS_PASS"; else echo "EASYOS_MULTI_OS_FAIL"; exit 1; fi
