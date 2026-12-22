#!/usr/bin/env bash
# run_android_binder.sh — base-linux E2E for the ring-3 /dev/binder driver.
#
# Builds linuxserver + imagefs_rs, packs a rootfs with servicemanager and the
# Android binder client test (tests/android_binder.c), and checks that:
#   - servicemanager opens /dev/binder, becomes context manager (handle 0)
#   - the client's BC_TRANSACTION(getService "manager") reaches servicemanager
#   - the BR_REPLY carries Status::ok + a BINDER_TYPE_HANDLE for "manager"
set -eu
export PATH="$HOME/.cargo/bin:$PATH"
HERE="$(cd "$(dirname "$0")" && pwd)"
S="$(cd "$HERE/.." && pwd)"
EASYRT="${EASYRT:-/root/work/easy-os-easyrt}"
ANDROID_DIR="${ANDROID_DIR:-/root/work/android}"
OUT="${CUBE_OUT:-/tmp/android_binder}"
TGT=x86_64-unknown-linux-gnu
LIB="$EASYRT/target/$TGT/debug/libeasyrt.rlib"
rm -rf "$OUT"; mkdir -p "$OUT/embed"

echo "[1/4] building imagefs_rs + linuxserver ($TGT)"
( cd "$EASYRT" && RUSTFLAGS="-C panic=abort -C opt-level=2" cargo build --target $TGT --offline >/dev/null 2>&1 )
rustc --edition 2021 --target $TGT -O -C panic=abort -C link-arg=-nostdlib -C link-arg=-static -C link-arg=-no-pie -C linker=cc \
  --extern easyrt="$LIB" -o "$OUT/embed/imagefs" \
  "${IMAGEFS_SRC:-/root/work/easy-os-cube/imagefs_rs/src/main.rs}" 2>/dev/null
mkdir -p "$OUT/lsrv/.cargo"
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

echo "[2/4] building Android binder client test"
# The client is a PIE Android ELF that invokes /dev/binder ioctls directly (no
# libbinder) and forks+execs servicemanager as the context manager.
gcc -O2 -fno-stack-protector -fno-builtin -nostdlib -fPIE -c "$HERE/android_binder.c" -o "$OUT/btest.o"
ld -m elf_x86_64 -pie --dynamic-linker /system/bin/linker64 "$OUT/btest.o" -o "$OUT/btest"

echo "[3/4] packing Android rootfs + launcher"
CUBE_CMD="/system/bin/linker64 /system/bin/btest" \
  python3 "$S/tools/android_rootfs.py" "$ANDROID_DIR" "$OUT/rootfs" bin/servicemanager >/dev/null 2>&1 || true
python3 "$S/tools/android_props.py" "$OUT/rootfs" "$ANDROID_DIR" >/dev/null
cp "$OUT/btest" "$OUT/rootfs/system/bin/btest"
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
if tr -d '\000' < "$OUT/run.log" | grep -q "SERVICE_HANDLE="; then
  echo "ANDROID_BINDER_PASS"
else
  echo "ANDROID_BINDER_FAIL"; exit 1
fi
