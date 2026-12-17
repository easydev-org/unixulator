#!/usr/bin/env bash
# run-bench.sh — 4-way Linux ABI benchmark (raw-syscall bench guest):
#   arm1: native binary (host Linux, direct)
#   arm2: base-linux (ptrace supervisor) + linux server  [WIP]
#   arm3: QEMU/KVM Linux VM (bzImage + initramfs /init -> /bench)
#   arm4: QEMU/KVM easyos + user-space linuxserver
#
# The bellwether is arm4 vs native; arm3 is the VM reference, arm2 the
# base-linux (no-VM) reference.
#
# Env:
#   KERNEL       easyos kernel.elf (default /tmp/kv3/build/kernel.elf)
#   EASYRT_DIR   easyrt checkout (default /tmp/easyrt3)
#   LINUX_BZIMAGE Linux VM bzImage (default /tmp/kv3/testprog/bzImage.bin)
#   REPEAT       iterations per arm (default 3)
set -eu
HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/../../.." && pwd)"
KERNEL="${KERNEL:-/tmp/kv4/build/kernel.elf}"
EASYRT_DIR="${EASYRT_DIR:-/tmp/easyrt3}"
LINUX_BZIMAGE="${LINUX_BZIMAGE:-/tmp/kv3/testprog/bzImage.bin}"
REPEAT="${REPEAT:-3}"
W="${BENCH_WORK:-/tmp/ux-bench}"; rm -rf "$W"; mkdir -p "$W"
export PATH="$HOME/.cargo/bin:$PATH"

GCC="gcc -static -nostdlib -no-pie -O2 -fno-builtin -fno-stack-protector -Wl,-Ttext-segment=0x8000000000 -Wl,-e,_start"
$GCC -o "$W/bench" "$HERE/bench.c"
$GCC -o "$W/benchchild" "$HERE/benchchild.c"
printf 'benchmark-data-line-0123456789-abcdefghijklmnopqrstuvwxyz-ABCDEFGHIJKLMNOPQRSTUVWXYZ-0123456789\n' > "$W/bench.dat"

echo "== arm1: native binary =="
for i in $(seq 1 "$REPEAT"); do "$W/bench" "$W/benchchild" "$W/bench.dat" | grep '^BENCH'; done

if [ -f "$LINUX_BZIMAGE" ]; then
    echo "== arm3: QEMU/KVM Linux VM =="
    gcc -static -O2 -o "$W/init" "$HERE/linux_vm_init.c"
    python3 "$HERE/mkcpio_boot.py" "$W/boot.cpio" "$W/init:init" "$W/bench:bench" "$W/benchchild:benchchild" "$W/bench.dat:bench.dat" >/dev/null
    for i in $(seq 1 "$REPEAT"); do
        timeout 40 qemu-system-x86_64 -machine q35,accel=kvm -cpu host -smp 1 -m 512M \
            -nographic -no-reboot -kernel "$LINUX_BZIMAGE" -initrd "$W/boot.cpio" \
            -append "console=ttyS0 rdinit=/init quiet panic=-1" > "$W/vm.log" 2>&1 || true
        tr -d '\000' < "$W/vm.log" | grep -a '^BENCH' | head -1
    done
fi

# ---------- arm2: base-linux + the SAME linuxserver (easyrt linux.rs) ----------
EASYRT_REPO="${EASYRT_REPO:-$ROOT/../easy-os-userland/build/deps/easy-os-easyrt}"
if [ -d "$EASYRT_REPO" ]; then
    echo "== arm2: base-linux + linuxserver (no ptrace, SUD/SIGSYS traps) =="
    mkdir -p "$W/lin/src"
    cp "$ROOT/tests/easyos/linuxserver/src/main.rs" "$W/lin/src/main.rs"
    cp "$ROOT/tests/easyos/linuxserver/build.rs" "$W/lin/build.rs"
    cat > "$W/lin/Cargo.toml" <<CEOF
[package]
name = "linuxserver"
version = "0.1.0"
edition = "2021"
build = "build.rs"
[[bin]]
name = "linuxserver"
path = "src/main.rs"
[dependencies]
easyrt = { path = "$EASYRT_REPO" }
[profile.release]
opt-level = 2
panic = "abort"
CEOF
    printf '/bin/bench\0/bin/benchchild\0/bench.dat\0' > "$W/lin/argv.bin"
    ( cd "$W/lin" && RUSTFLAGS="-C link-arg=-nostdlib -C link-arg=-static -C link-arg=-no-pie -C panic=abort -C opt-level=2" \
        LSRV_PROG=/bin/bench LSRV_ARGV="$W/lin/argv.bin" LSRV_GUEST_ELF="$W/bench" \
        LSRV_DIRS="/bin" LSRV_FILES="/bin/benchchild=$W/benchchild;/bench.dat=$W/bench.dat;" \
        cargo build --release --target x86_64-unknown-linux-gnu --offline 2>&1 | grep -E '^error|Finished' | tail -2 )
    for i in $(seq 1 "$REPEAT"); do
        timeout 120 "$W/lin/target/x86_64-unknown-linux-gnu/release/linuxserver" 2>&1 | grep -a '^BENCH' | head -1
    done
fi

if [ -f "$KERNEL" ] && [ -d "$EASYRT_DIR" ]; then
    echo "== arm4: QEMU/KVM easyos + linuxserver =="
    mkdir -p "$W/src" "$W/.cargo"
    cp "$ROOT/tests/easyos/linuxserver/src/main.rs" "$W/src/main.rs"
    cp "$ROOT/tests/easyos/linuxserver/build.rs" "$W/build.rs"
    cat > "$W/Cargo.toml" <<CEOF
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
    cat > "$W/.cargo/config.toml" <<'CEOF'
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
    printf '/bin/bench\0/bin/benchchild\0/bench.dat\0' > "$W/argv.bin"
    ( cd "$W" && LSRV_PROG=/bin/bench LSRV_ARGV="$W/argv.bin" LSRV_GUEST_ELF="$W/bench" \
        LSRV_DIRS="/bin" LSRV_FILES="/bin/benchchild=$W/benchchild;/bench.dat=$W/bench.dat;" \
        cargo build --release --offline 2>&1 | grep -E '^error|Finished' | tail -2 )
    for i in $(seq 1 "$REPEAT"); do
        timeout "$(( ${BENCH_TIMEOUT:-150} ))" qemu-system-x86_64 -machine microvm,accel=kvm -cpu host -smp 1 -m 512M \
            -nographic -no-reboot -global virtio-mmio.force-legacy=false \
            -kernel "$KERNEL" -initrd "$W/target/x86_64-unknown-none/release/linuxserver" > "$W/eos.log" 2>&1 || true
        tr -d '\000' < "$W/eos.log" | grep -a '^BENCH' | head -1
    done
fi
