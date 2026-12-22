#!/usr/bin/env bash
# build_and_launch_easyos.sh — build imagefs_rs + unixulator/linuxserver for
# x86_64-unknown-none, pack an Android rootfs, and boot easyos in QEMU/KVM.
set -eu
export PATH="$HOME/.cargo/bin:$PATH"
TGT=x86_64-unknown-none
EASYRT="${EASYRT:-/root/work/easy-os-easyrt}"
KERNEL="${EASY_KERNEL:-/root/work/easy-os-kernel}/build/kernel.elf"
OUT="${OUT:-/tmp/and_easyos}"
ANDROID_DIR="${ANDROID_DIR:-/root/work/android}"
UNI="/root/work/unixulator"
CUBE="/root/work/easy-os-cube"
IMAGEFS_SRC="${IMAGEFS_SRC:-$CUBE/imagefs_rs/src/main.rs}"
BINS="${BINS:-bin/toybox}"
CUBE_CMD="${CUBE_CMD:-/system/bin/linker64 /system/bin/toybox echo ANDROID_EASYOS_OK}"
RUNTIMEOUT="${RUNTIMEOUT:-90}"
EXPECT="${EXPECT:-ANDROID_EASYOS_OK}"

CFLAGS="-C panic=abort -C relocation-model=pic -C opt-level=2 -C debuginfo=0 -C link-arg=-nostdlib -C link-arg=-static -C link-arg=-no-pie -C link-arg=--image-base=0x8000000000 -C link-arg=--build-id=none"

rm -rf "$OUT"; mkdir -p "$OUT/embed" "$OUT/w"
LIB="$EASYRT/target/$TGT/release/libeasyrt.rlib"
[ -f "$LIB" ] || { echo "easyrt for $TGT not built"; exit 1; }

echo "[1/4] building imagefs_rs + linuxserver ($TGT)"
rustc --edition 2021 --target $TGT $CFLAGS --extern easyrt="$LIB" -o "$OUT/imagefs" "$IMAGEFS_SRC" 2>&1 | grep -E "^error" -A6 | head -20 || true
[ -x "$OUT/imagefs" ] || { echo "imagefs build failed"; exit 1; }

cp "$UNI/src/main.rs" "$UNI/src/vfs.rs" "$UNI/src/logd.rs" "$UNI/build.rs" "$OUT/w/"
cp "$UNI/Cargo.toml" "$UNI/Cargo.lock" "$OUT/w/" 2>/dev/null || true
mkdir -p "$OUT/w/vdso" "$OUT/w/fastlib" "$OUT/w/.cargo"
cp "$UNI/vdso/"* "$OUT/w/vdso/" 2>/dev/null || true
cp "$UNI/fastlib/"* "$OUT/w/fastlib/" 2>/dev/null || true
sed -i 's#path = "src/main.rs"#path = "main.rs"#' "$OUT/w/Cargo.toml" 2>/dev/null || true
# drop the git dependency (offline): use the local easyrt checkout
python3 - "$OUT/w/Cargo.toml" "$EASYRT" <<'PY'
import sys
p, easyrt = sys.argv[1], sys.argv[2]
s = open(p).read()
import re
s = re.sub(r'easyrt\s*=\s*\{[^}]*\}', 'easyrt = { path = "%s" }' % easyrt, s)
open(p, 'w').write(s)
PY
cat > "$OUT/w/.cargo/config.toml" <<'CEOF'
[build]
target = "x86_64-unknown-none"
[target.x86_64-unknown-none]
rustflags = ["-C","panic=abort","-C","relocation-model=pic","-C","opt-level=2","-C","debuginfo=0","-C","link-arg=-nostdlib","-C","link-arg=-static","-C","link-arg=-no-pie","-C","link-arg=--image-base=0x8000000000","-C","link-arg=--build-id=none"]
CEOF
( cd "$OUT/w" && LSRV_PROG=/system/bin/linker64 LSRV_ARGV=/dev/null LSRV_FILES="" LSRV_DIRS="" \
    cargo build --release --offline 2>&1 | grep -E "^error" -A8 | head -30 || true )
LSO="$OUT/w/target/$TGT/release/linuxserver"
[ -x "$LSO" ] || { echo "linuxserver build failed"; exit 1; }

echo "[2/4] packing Android rootfs"
CUBE_CMD="$CUBE_CMD" python3 "$UNI/tools/android_rootfs.py" "$ANDROID_DIR" "$OUT/rootfs" $BINS >/dev/null 2>&1 || true
python3 "$CUBE/tools/cubepack.py" "$OUT/rootfs" "$OUT/rootfs.img" | tail -1

echo "[3/4] building launcher ($TGT)"
# Embed the three payloads with include_bytes! (a multi-MB byte-array literal
# makes rustc consume gigabytes of RAM and minutes of CPU).
cp "$OUT/imagefs" "$OUT/img_imagefs.bin"
cp "$LSO" "$OUT/img_linuxserver.bin"
cp "$OUT/rootfs.img" "$OUT/img_rootfs.bin"
cp "$CUBE/tests/zone_linux_rootfs.rs" "$OUT/launch.rs"
python3 - "$OUT/launch.rs" <<'PY'
import sys
p = sys.argv[1]
s = open(p).read()
old = 'include!(concat!(env!("OUT_DIR"), "/zone_embed.rs"));'
new = ('const IMAGEFS_ELF: &[u8] = include_bytes!("img_imagefs.bin");\n'
       'const LINUXSERVER_ELF: &[u8] = include_bytes!("img_linuxserver.bin");\n'
       'const ROOTFS_IMG: &[u8] = include_bytes!("img_rootfs.bin");')
assert old in s
s = s.replace(old, new)
open(p, 'w').write(s)
PY
rustc --edition 2021 --target $TGT $CFLAGS --extern easyrt="$LIB" -o "$OUT/launch" "$OUT/launch.rs" 2>&1 | grep -E "^error" -A6 | head -20 || true
[ -x "$OUT/launch" ] || { echo "launcher build failed"; exit 1; }

echo "[4/4] booting easyos KVM"
LOG="$OUT/serial.log"
timeout "$RUNTIMEOUT" qemu-system-x86_64 -machine microvm,accel=kvm -cpu host -smp 1 -m 512M \
  -nographic -no-reboot -global virtio-mmio.force-legacy=false \
  -kernel "$KERNEL" -initrd "$OUT/launch" > "$LOG" 2>&1 || true
tr -d '\000\r' < "$LOG" | tail -30
if tr -d '\000\r' < "$LOG" | grep -q "$EXPECT"; then
  echo "ANDROID_EASYOS_PASS"
else
  echo "ANDROID_EASYOS_FAIL"; exit 1
fi
