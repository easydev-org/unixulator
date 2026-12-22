#!/usr/bin/env bash
# run_android_ashmem.sh — base-linux E2E for /dev/ashmem + memfd sealing.
set -eu
export PATH="$HOME/.cargo/bin:$PATH"
HERE="$(cd "$(dirname "$0")" && pwd)"
S="$(cd "$HERE/.." && pwd)"
EASYRT="${EASYRT:-/root/work/easy-os-easyrt}"
ANDROID_DIR="${ANDROID_DIR:-/root/work/android}"
OUT="${CUBE_OUT:-/tmp/android_ashmem}"
TGT=x86_64-unknown-linux-gnu
LIB="$EASYRT/target/$TGT/debug/libeasyrt.rlib"
rm -rf "$OUT"; mkdir -p "$OUT/embed" "$OUT/lsrv/.cargo"

echo "[1/4] building imagefs_rs + linuxserver ($TGT)"
( cd "$EASYRT" && RUSTFLAGS="-C panic=abort -C opt-level=2" cargo build --target $TGT --offline >/dev/null 2>&1 )
rustc --edition 2021 --target $TGT -O -C panic=abort -C link-arg=-nostdlib -C link-arg=-static -C link-arg=-no-pie -C linker=cc \
  --extern easyrt="$LIB" -o "$OUT/embed/imagefs" \
  "${IMAGEFS_SRC:-/root/work/easy-os-cube/imagefs_rs/src/main.rs}" 2>/dev/null
cp -r "$S/src" "$S/build.rs" "$S/Cargo.toml" "$S/Cargo.lock" "$S/vdso" "$S/fastlib" "$OUT/lsrv/"
sed -i "s#easyrt = .*#easyrt = { path = \"$EASYRT\" }#" "$OUT/lsrv/Cargo.toml"
cat > "$OUT/lsrv/.cargo/config.toml" <<CEOF
[build]
target = "$TGT"
[target.$TGT]
rustflags = ["-C","panic=abort","-C","link-arg=-nostdlib","-C","link-arg=-static","-C","link-arg=-no-pie","-C","opt-level=2"]
CEOF
( cd "$OUT/lsrv" && LSRV_PROG=/system/bin/linker64 LSRV_FILES="" LSRV_DIRS="" \
    LSRV_ARGV=/dev/null LSRV_CMD=/dev/null LSRV_STDIN=/dev/null \
    cargo build --release --offline 2>&1 | grep -E "^error" -A6 | head -20 || true )
cp "$OUT/lsrv/target/$TGT/release/linuxserver" "$OUT/embed/linuxserver"

echo "[2/4] building ashmem test"
gcc -O2 -fno-stack-protector -fno-builtin -nostdlib -fPIE -c "$HERE/android_ashmem.c" -o "$OUT/atest.o"
ld -m elf_x86_64 -pie --dynamic-linker /system/bin/linker64 "$OUT/atest.o" -o "$OUT/atest"

echo "[3/4] packing rootfs + launcher"
CUBE_CMD="/system/bin/linker64 /system/bin/atest" \
  python3 "$S/tools/android_rootfs.py" "$ANDROID_DIR" "$OUT/rootfs" bin/toybox >/dev/null 2>&1 || true
python3 "$S/tools/android_props.py" "$OUT/rootfs" "$ANDROID_DIR" >/dev/null
cp "$OUT/atest" "$OUT/rootfs/system/bin/atest"
python3 "${CUBEPACK:-/root/work/easy-os-cube/tools/cubepack.py}" "$OUT/rootfs" "$OUT/embed/rootfs.img" >/dev/null
cp "$S/tests/android_launch.rs" "$OUT/launch.rs"
rustc --edition 2021 --target $TGT -O -C panic=abort -C link-arg=-nostdlib -C link-arg=-static -C link-arg=-no-pie -C linker=cc \
  --extern easyrt="$LIB" -o "$OUT/launch" "$OUT/launch.rs" 2>/dev/null

echo "[4/4] running"
set +e
timeout 30 "$OUT/launch" > "$OUT/run.log" 2>&1
RC=$?
set -e
tr -d '\000' < "$OUT/run.log" | grep -vE '^\[mk\]' | tail -25
echo "launch rc=$RC"
if tr -d '\000' < "$OUT/run.log" | grep -q "ASHMEM_OK"; then
  echo "ANDROID_ASHMEM_PASS"
else
  echo "ANDROID_ASHMEM_FAIL"; exit 1
fi
