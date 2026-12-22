#!/usr/bin/env bash
# run_android_linux.sh — base-linux E2E: run an Android binary (default:
# linker64 + toybox) through unixulator's linuxserver under the easyrt v2
# mechanism emulation. No kernel, no VM.
#
# Env:
#   ANDROID_DIR  unpacked Android x86_64 dir (default /root/work/android)
#   EASYRT       easy-os-easyrt checkout
#   IMAGEFS_SRC  imagefs_rs main.rs (from easy-os-cube)
#   CUBE_CMD     guest argv override (space separated; default echo marker)
#   BINS         system-relative binaries to include (default system/bin/toybox)
set -eu
HERE="$(cd "$(dirname "$0")" && pwd)"
S="$(cd "$HERE/.." && pwd)"
ANDROID_DIR="${ANDROID_DIR:-/root/work/android}"
EASYRT="${EASYRT:-/root/work/easy-os-easyrt}"
IMAGEFS_SRC="${IMAGEFS_SRC:-/root/work/easy-os-cube/imagefs_rs/src/main.rs}"
OUT="${CUBE_OUT:-/tmp/android_linux}"
BINS="${BINS:-bin/toybox}"
TGT=x86_64-unknown-linux-gnu
rm -rf "$OUT"; mkdir -p "$OUT/embed"
export PATH="$HOME/.cargo/bin:$PATH"

echo "[1/4] building easyrt ($TGT)"
( cd "$EASYRT" && RUSTFLAGS="-C panic=abort -C opt-level=2" cargo build --target $TGT --offline >/dev/null 2>&1 )
LIB="$EASYRT/target/$TGT/debug/libeasyrt.rlib"
[ -f "$LIB" ] || { echo "no easyrt lib"; exit 1; }

echo "[2/4] building imagefs_rs + linuxserver"
mkdir -p "$OUT/imgfs"; cp "$IMAGEFS_SRC" "$OUT/imgfs/main.rs"
rustc --edition 2021 --target $TGT -O -C panic=abort -C link-arg=-nostdlib -C link-arg=-static -C link-arg=-no-pie -C linker=cc \
  --extern easyrt="$LIB" -o "$OUT/embed/imagefs" "$OUT/imgfs/main.rs" 2>&1 | grep -E "^error" -A6 | head -20 || true
[ -x "$OUT/embed/imagefs" ] || { echo "imagefs build failed"; exit 1; }
mkdir -p "$OUT/lsrv"
cp -r "$S/src" "$S/build.rs" "$S/Cargo.toml" "$S/Cargo.lock" "$S/vdso" "$S/fastlib" "$S/.cargo" "$OUT/lsrv/"
sed -i "s#easyrt = .*#easyrt = { path = \"$EASYRT\" }#" "$OUT/lsrv/Cargo.toml"
# Force the base-linux target regardless of the repo's easyos .cargo/config.toml.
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

echo "[3/4] packing Android rootfs image"
python3 "$S/tools/android_rootfs.py" "$ANDROID_DIR" "$OUT/rootfs" $BINS
python3 "${CUBEPACK:-/root/work/easy-os-cube/tools/cubepack.py}" "$OUT/rootfs" "$OUT/embed/rootfs.img" | tail -1

echo "[4/4] building launcher and running"
cp "$S/tests/android_launch.rs" "$OUT/launch.rs"
rustc --edition 2021 --target $TGT -O -C panic=abort -C link-arg=-nostdlib -C link-arg=-static -C link-arg=-no-pie -C linker=cc \
  --extern easyrt="$LIB" -o "$OUT/launch" "$OUT/launch.rs" 2>&1 | grep -E "^error" -A6 | head -20 || true
set +e
timeout 30 "$OUT/launch" > "$OUT/run.log" 2>&1
RC=$?
set -e
tr -d '\000' < "$OUT/run.log" | tail -30
echo "launch rc=$RC"
if tr -d '\000' < "$OUT/run.log" | grep -q "${EXPECT:-ANDROID_LINKER_OK}"; then
  echo "ANDROID_LINUX_PASS"
else
  echo "ANDROID_LINUX_FAIL"; exit 1
fi
