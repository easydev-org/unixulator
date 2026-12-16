#!/usr/bin/env bash
# run.sh — reproduce the easyos-backend end-to-end verification.
#
# Requires (all in the same environment):
#   * a qemu-system-x86_64 with /dev/kvm
#   * easy-os-kernel checked out at a commit with syscall delegation
#     (>= e32945651: unix_* + x86 PC idx 17 + SUP_READMEM/WRITEMEM) and built
#     (build.sh -> build/kernel.elf)
#   * easy-os-easyrt built for x86_64-unknown-none (exports e::sup_readmem etc.)
#
# It builds a freestanding Linux ABI binary (rawhello.c) linked at 0x8000000000,
# embeds it in the supervisor probe (probe.rs), builds the probe against easyrt for
# x86_64-unknown-none, and boots it as the kernel's -initrd. Success = the serial
# console shows "HELLO" (the supervisor read the guest's write() buffer across
# address spaces via SUP_READMEM and emitted it) and no #PF/#GP.
set -eu
HERE="$(cd "$(dirname "$0")" && pwd)"
: "${EASY_KERNEL:?set EASY_KERNEL to the easy-os-kernel checkout}"
: "${EASYRT_LIB:?set EASYRT_LIB to libeasyrt.rlib for x86_64-unknown-none}"
KERNEL="${EASY_KERNEL}/build/kernel.elf"

echo "[easyos] building freestanding Linux guest (rawhello.c) @ 0x8000000000"
gcc -static -nostdlib -no-pie -Wl,-Ttext-segment=0x8000000000 \
    -o "$HERE/rawhi" "$HERE/rawhello.c"
python3 - "$HERE/rawhi" "$HERE/rawhi_embed.rs" <<'PY'
import sys
d=open(sys.argv[1],"rb").read()
open(sys.argv[2],"w").write("pub static HELLO: &[u8] = &["+",".join(str(b) for b in d)+"];\n")
PY

echo "[easyos] building supervisor probe (probe.rs) for x86_64-unknown-none"
rustc --edition 2021 --target x86_64-unknown-none -C panic=abort \
    -C relocation-model=pic -C opt-level=2 -C debuginfo=0 \
    -C link-arg=-nostdlib -C link-arg=-static -C link-arg=-no-pie \
    -C link-arg=--image-base=0x8000000000 -C link-arg=--build-id=none \
    --extern easyrt="$EASYRT_LIB" -o "$HERE/probe.elf" "$HERE/probe.rs"

echo "[easyos] booting: kernel + probe as -initrd"
LOG="$HERE/serial.log"
timeout 20 qemu-system-x86_64 -machine microvm,accel=kvm -cpu host -smp 1 -m 256M \
    -nographic -no-reboot -kernel "$KERNEL" -initrd "$HERE/probe.elf" 2>&1 | tee "$LOG" || true

if grep -q "HELLO" "$LOG"; then
    echo "EASYOS_BACKEND_PASS (supervisor read guest write() buffer via SUP_READMEM and emitted it)"
else
    echo "EASYOS_BACKEND_FAIL"
    exit 1
fi
rm -f "$HERE/rawhi" "$HERE/probe.elf" "$HERE/serial.log"
