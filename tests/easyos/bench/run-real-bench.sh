#!/usr/bin/env bash
# run-real-bench.sh — realistic-workload 4-way benchmark.
#   arm1 native / arm2 base-linux+linuxserver / arm3 QEMU/KVM Linux VM /
#   arm4 QEMU/KVM easyos+linuxserver
# Every workload runs through /bin/dash -c on the same Debian trixie userland
# (dash, cat, jq, rg, gzip) over the same data files; real_runner.c reports
# wall-clock ms (including fork+exec of dash and the workload children).
#
# Env:
#   REALROOT    Debian rootfs (default /tmp/realroot; needs bin/dash, bin/cat,
#               usr/bin/{jq,rg,gzip}, libs incl. libjq/libonig)
#   KERNEL      easyos kernel.elf (default /tmp/kvhost/build/kernel.elf)
#   EASYRT_DIR  easyrt checkout (default /root/easy-os-userland/build/deps/easy-os-easyrt)
#   LINUX_BZIMAGE Linux VM bzImage (default /root/easy-os-kernel/testprog/bzImage.bin)
#   PREBUILT    optional dir with prebuilt {lin,eos}_<name> linuxserver images
#   QEMU_ACCEL  kvm|tcg (default: kvm if /dev/kvm else tcg)
set -eu
HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/../../.." && pwd)"
REALROOT="${REALROOT:-/tmp/realroot}"
KERNEL="${KERNEL:-/tmp/kvhost/build/kernel.elf}"
EASYRT_DIR="${EASYRT_DIR:-/root/easy-os-userland/build/deps/easy-os-easyrt}"
LINUX_BZIMAGE="${LINUX_BZIMAGE:-/root/easy-os-kernel/testprog/bzImage.bin}"
PREBUILT="${PREBUILT:-}"
W="${REAL_BENCH_WORK:-/tmp/ux-realbench}"; rm -rf "$W"; mkdir -p "$W"
export PATH="$HOME/.cargo/bin:$PATH"
if [ -z "${QEMU_ACCEL:-}" ]; then
    if [ -r /dev/kvm ] && [ -w /dev/kvm ]; then QEMU_ACCEL=kvm; else QEMU_ACCEL=tcg; fi
fi

LD="$REALROOT/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2"
LIBC="$REALROOT/lib/x86_64-linux-gnu/libc.so.6"
DASH="$REALROOT/bin/dash"; CAT="$REALROOT/bin/cat"
JQ="$REALROOT/usr/bin/jq"; RG="$REALROOT/usr/bin/rg"; GZIP="$REALROOT/usr/bin/gzip"
LIBJQ="$REALROOT/lib/x86_64-linux-gnu/libjq.so.1"; LIBONIG="$REALROOT/lib/x86_64-linux-gnu/libonig.so.5"
LIBM="$REALROOT/lib/x86_64-linux-gnu/libm.so.6"; LIBGCC="$REALROOT/lib/x86_64-linux-gnu/libgcc_s.so.1"
PCRE2="$REALROOT/lib/x86_64-linux-gnu/libpcre2-8.so.0"
for f in "$DASH" "$CAT" "$JQ" "$RG" "$GZIP" "$LD" "$LIBC" "$LIBJQ" "$LIBONIG" "$LIBM" "$LIBGCC" "$PCRE2"; do
    [ -f "$f" ] || { echo "SKIP: missing $f"; exit 0; }
done

# ---------- data ----------
if [ ! -f "$W/big.json" ]; then
python3 - "$W" <<'PY'
import sys, os
w = sys.argv[1]; os.makedirs(w, exist_ok=True)
with open(os.path.join(w, "big.json"), "w") as f:
    f.write("[")
    for i in range(20000):
        if i: f.write(",")
        f.write('{"k":%d,"v":"value-%d-%s","s":%d}' % (i, i, "abcdefghij"[i % 10] * 8, i * 3))
    f.write("]")
with open(os.path.join(w, "text.txt"), "w") as f:
    for i in range(60000):
        f.write("line %06d the quick brown fox jumps over the lazy dog 0123456789 %s\n" %
                (i, "NEEDLE" if i % 500 == 0 else "....."))
PY
fi
GCC_STATIC="gcc -static -nostdlib -no-pie -O2 -fno-builtin -fno-stack-protector -Wl,-Ttext-segment=0x8000000000 -Wl,-e,_start"
$GCC_STATIC -o "$W/runner" "$HERE/real_runner.c"

WORKLOADS=(
  "jq|jq 'length' /data/big.json|big.json"
  "rg|rg -c NEEDLE /data/text.txt|text.txt"
  "gzip|gzip -c /data/text.txt > /dev/null|text.txt"
  "dash|i=0; while [ \$i -lt 40 ]; do cat /data/text.txt > /dev/null; i=\$((i+1)); done|text.txt"
)

FILES_BASE="/lib64/ld-linux-x86-64.so.2=$LD;/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2=$LD;/lib/x86_64-linux-gnu/libc.so.6=$LIBC;/bin/dash=$DASH;/bin/cat=$CAT;/bin/jq=$JQ;/bin/rg=$RG;/bin/gzip=$GZIP;/lib/x86_64-linux-gnu/libjq.so.1=$LIBJQ;/lib/x86_64-linux-gnu/libonig.so.5=$LIBONIG;/lib/x86_64-linux-gnu/libm.so.6=$LIBM;/lib/x86_64-linux-gnu/libgcc_s.so.1=$LIBGCC;/lib/x86_64-linux-gnu/libpcre2-8.so.0=$PCRE2"
DIRS="/bin;/etc;/lib;/lib64;/lib/x86_64-linux-gnu;/usr;/usr/bin;/data"

build_lsrv() { # <outdir> <target> <cmd> <datafile>
    local out="$1" target="$2" cmd="$3" data="$4"
    rm -rf "$out"; mkdir -p "$out/src" "$out/.cargo"
    cp "$ROOT/tests/easyos/linuxserver/src/main.rs" "$out/src/main.rs"
    cp "$ROOT/tests/easyos/linuxserver/build.rs" "$out/build.rs"
    mkdir -p "$out/vdso"; cp "$ROOT/tests/easyos/linuxserver/vdso/"* "$out/vdso/"
    cat > "$out/Cargo.toml" <<CEOF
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
    printf '/bin/runner\0%s\0' "$cmd" > "$out/argv.bin"
    local files="$FILES_BASE;/data/$(basename "$data")=$data"
    if [ "$target" = "x86_64-unknown-none" ]; then
        cat > "$out/.cargo/config.toml" <<'CEOF'
[build]
target = "x86_64-unknown-none"
[target.x86_64-unknown-none]
rustflags = ["-C","panic=abort","-C","relocation-model=pic","-C","opt-level=2","-C","debuginfo=0","-C","link-arg=-nostdlib","-C","link-arg=-static","-C","link-arg=-no-pie","-C","link-arg=--image-base=0x8000000000","-C","link-arg=--build-id=none"]
CEOF
        ( cd "$out" && LSRV_PROG=/bin/runner LSRV_ARGV="$out/argv.bin" LSRV_GUEST_ELF="$W/runner" \
            LSRV_DIRS="$DIRS" LSRV_FILES="$files" cargo build --release --offline 2>&1 | grep -E '^error' | head -3 )
    else
        cat > "$out/.cargo/config.toml" <<'CEOF'
[build]
target = "x86_64-unknown-linux-gnu"
[target.x86_64-unknown-linux-gnu]
rustflags = ["-C","link-arg=-nostdlib","-C","link-arg=-static","-C","link-arg=-no-pie","-C","panic=abort","-C","opt-level=2"]
CEOF
        ( cd "$out" && LSRV_PROG=/bin/runner LSRV_ARGV="$out/argv.bin" LSRV_GUEST_ELF="$W/runner" \
            LSRV_DIRS="$DIRS" LSRV_FILES="$files" cargo build --release --offline 2>&1 | grep -E '^error' | head -3 )
    fi
}

if [ "${SKIP_BUILD:-0}" != "1" ]; then
echo "== arm1: native =="
for wl in "${WORKLOADS[@]}"; do
    IFS='|' read -r name cmd data <<< "$wl"
    timeout 60 "$W/runner" "$cmd" 2>/dev/null | grep -a '^REAL' | sed "s/^/native $name /"
done

echo "== arm2: base-linux + linuxserver =="
for wl in "${WORKLOADS[@]}"; do
    IFS='|' read -r name cmd data <<< "$wl"
    build_lsrv "$W/lin_$name" x86_64-unknown-linux-gnu "$cmd" "$W/$data"
    timeout 60 "$W/lin_$name/target/x86_64-unknown-linux-gnu/release/linuxserver" 2>/dev/null | grep -a '^REAL' | sed "s/^/base-linux $name /"
done
fi

if [ -f "$LINUX_BZIMAGE" ] && [ "${SKIP_VM:-0}" != "1" ]; then
    echo "== arm3: QEMU/$QEMU_ACCEL Linux VM =="
    for wl in "${WORKLOADS[@]}"; do
        IFS='|' read -r name cmd data <<< "$wl"
        printf '%s\n' "$cmd" > "$W/cmd"
        python3 "$HERE/mkcpio_boot.py" "$W/boot.cpio" \
            "$W/runner:init" "$W/cmd:cmd" \
            "$DASH:bin/dash" "$CAT:bin/cat" "$JQ:usr/bin/jq" "$RG:usr/bin/rg" "$GZIP:usr/bin/gzip" \
            "$LD:lib64/ld-linux-x86-64.so.2" "$LD:lib/x86_64-linux-gnu/ld-linux-x86-64.so.2" \
            "$LIBC:lib/x86_64-linux-gnu/libc.so.6" "$LIBJQ:lib/x86_64-linux-gnu/libjq.so.1" \
            "$LIBONIG:lib/x86_64-linux-gnu/libonig.so.5" "$LIBM:lib/x86_64-linux-gnu/libm.so.6" \
            "$LIBGCC:lib/x86_64-linux-gnu/libgcc_s.so.1" "$PCRE2:lib/x86_64-linux-gnu/libpcre2-8.so.0" \
            "$W/$data:data/$data" >/dev/null
        timeout 90 qemu-system-x86_64 -machine q35,accel="$QEMU_ACCEL" -cpu max -smp 1 -m 512M \
            -nographic -no-reboot -kernel "$LINUX_BZIMAGE" -initrd "$W/boot.cpio" \
            -append "console=ttyS0 rdinit=/init quiet panic=-1" > "$W/vm_$name.log" 2>&1 || true
        tr -d '\000\r' < "$W/vm_$name.log" | grep -ao 'REAL .*' | head -1 | sed "s/^/linux-vm $name /"
    done
fi

if [ -f "$KERNEL" ] && [ "${SKIP_EOS:-0}" != "1" ]; then
    echo "== arm4: QEMU/$QEMU_ACCEL easyos + linuxserver =="
    for wl in "${WORKLOADS[@]}"; do
        IFS='|' read -r name cmd data <<< "$wl"
        if [ -n "$PREBUILT" ]; then
            img="$PREBUILT/eos_$name"
        else
            build_lsrv "$W/eos_$name" x86_64-unknown-none "$cmd" "$W/$data"
            img="$W/eos_$name/target/x86_64-unknown-none/release/linuxserver"
        fi
        timeout 120 qemu-system-x86_64 -machine microvm,accel="$QEMU_ACCEL" -cpu max -smp 1 -m 512M \
            -nographic -no-reboot -global virtio-mmio.force-legacy=false \
            -kernel "$KERNEL" -initrd "$img" > "$W/eos_$name.log" 2>&1 || true
        tr -d '\000\r' < "$W/eos_$name.log" | grep -ao 'REAL .*' | head -1 | sed "s/^/easyos $name /"
    done
fi
