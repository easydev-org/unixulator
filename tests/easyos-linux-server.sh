#!/usr/bin/env bash
# easyos-linux-server.sh — route B prototype: a user-space Linux ABI kernel
# server on easyos, using the kernel's ABI v2 shared trap-frame delegation
# (TCB.SetTrapFrame / SetHandler / Resume) + VSpace Map/Unmap/Protect.
#
# The server (tests/easyos/linuxserver/src/main.rs) embeds a raw static Linux
# x86_64 guest (built from guest.c, no libc), parses its PT_LOAD segments
# itself, builds a VSpace out of Frame objects, creates a TCB bound to that
# VSpace, and serves the guest's Linux syscalls by reading/editing the shared
# trap-frame page. It implements write(1), mmap(9), brk(12), getpid(39),
# exit(60)/exit_group(231), plus a demand pager for fault events.
#
# No SUP_* debugger syscalls and no cross-address-space copies: the server
# holds the Frame caps and maps them into its own space to access guest memory,
# and into the guest VSpace with VSPACE_MAP.
#
# Requires: EASY_KERNEL (kernel ABI v2 with shared trap frames), EASYRT_DIR
# (easyrt de2fe63+), gcc (host, to build the guest), cargo/rustc with the
# x86_64-unknown-none target, qemu-system-x86_64 + /dev/kvm.
set -eu
HERE="$(cd "$(dirname "$0")" && pwd)"; ROOT="$(cd "$HERE/.." && pwd)"
: "${EASY_KERNEL:?set EASY_KERNEL}"; : "${EASYRT_DIR:?set EASYRT_DIR}"
KERNEL="$EASY_KERNEL/build/kernel.elf"
WORK="${TMPDIR:-/tmp}/ux-easyos-linuxserver"; rm -rf "$WORK"; mkdir -p "$WORK/src" "$WORK/.cargo"
SRC="$HERE/easyos/linuxserver"

# 1) Build the raw Linux guest (static, non-PIE, linked at 0x80_0000_0000).
gcc -static -nostdlib -no-pie -O2 -fno-builtin -fno-stack-protector \
    -Wl,-Ttext-segment=0x8000000000 -Wl,-e,_start \
    -o "$WORK/src/guest.elf" "$SRC/guest.c" || { echo "SKIP: gcc cannot build guest"; exit 0; }
readelf -h "$WORK/src/guest.elf" | grep -q EXEC || { echo "FAIL: guest not ET_EXEC"; exit 1; }

# 2) Assemble the server crate (easyrt from EASYRT_DIR, guest embedded).
cp "$SRC/src/main.rs" "$WORK/src/main.rs"
cat > "$WORK/Cargo.toml" <<CEOF
[package]
name = "linuxserver"
version = "0.1.0"
edition = "2021"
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
( cd "$WORK" && export PATH="$HOME/.cargo/bin:$PATH"; cargo build --release --offline ) 2>&1 | grep -E '^error|Finished' | tail -2
ELF="$WORK/target/x86_64-unknown-none/release/linuxserver"
[ -f "$ELF" ] || { echo "FAIL: build"; exit 1; }

echo "[eos-lsrv] booting kernel + user-space Linux server"
LOG="$WORK/serial.log"
timeout 30 qemu-system-x86_64 -machine microvm,accel=kvm -cpu host -smp 1 -m 512M \
    -nographic -no-reboot -global virtio-mmio.force-legacy=false \
    -kernel "$KERNEL" -initrd "$ELF" > "$LOG" 2>&1 || true
OUT=$(tr -d '\000' < "$LOG")
printf '%s\n' "$OUT" | grep -aE '\[lsrv\]|HELLO-FROM|MMAP-|PAGER-|BYE-FROM|#PF|unknown' | head -12
if printf '%s' "$OUT" | grep -q 'HELLO-FROM-LINUX-GUEST' \
   && printf '%s' "$OUT" | grep -q 'MMAP-OK' \
   && printf '%s' "$OUT" | grep -q 'PAGER-OK' \
   && printf '%s' "$OUT" | grep -q 'BYE-FROM-LINUX-GUEST' \
   && printf '%s' "$OUT" | grep -q '\[lsrv\] guest exit'; then
    echo "EASYOS_LINUX_SERVER_PASS (user-space Linux ABI server: shared trap frame + VSpace frames + demand pager on easyos)"
else
    echo "EASYOS_LINUX_SERVER_FAIL"; exit 1
fi
