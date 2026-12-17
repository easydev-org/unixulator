#!/usr/bin/env bash
# easyos-kernel.sh — prepare the easyos kernel used by the easyos-backend tests.
#
# The easyos backend needs a kernel with the delegation + supervisor extensions that
# live in docs/kernel-etdyn-poc.patch (rebased on easy-os-kernel main):
#   SUP_MMAP/SETFS/THREAD/FORK/SET_BOOT_ARGV, ET_DYN + initial argv/auxv stack,
#   fs_base/MSR_FS_BASE, full-frame fork child, #MF/#XM handlers.
#
# Usage: tools/easyos-kernel.sh <outdir> [kernel-src-dir]
#   outdir            gets build/kernel.elf (+ the patched source tree in outdir/src)
#   kernel-src-dir    existing easy-os-kernel checkout; default: clone main from GitHub
set -eu
HERE="$(cd "$(dirname "$0")" && pwd)"; ROOT="$(cd "$HERE/.." && pwd)"
OUT="${1:?usage: easyos-kernel.sh <outdir> [kernel-src-dir]}"
SRC="${2:-}"
mkdir -p "$OUT"
if [ ! -f "$OUT/build/kernel.elf" ]; then
    if [ -z "$SRC" ]; then
        SRC="$OUT/src"
        if [ ! -d "$SRC/.git" ]; then
            git clone --depth 50 https://github.com/easydev-org/easy-os-kernel.git "$SRC"
        fi
    fi
    ( cd "$SRC" && git apply --whitespace=nowarn "$ROOT/docs/kernel-etdyn-poc.patch" ) \
        || { echo "FAIL: kernel patch does not apply (kernel main moved?)"; exit 1; }
    ( cd "$SRC" && ./build.sh )
    mkdir -p "$OUT/build"
    cp "$SRC/build/kernel.elf" "$OUT/build/kernel.elf"
fi
ls -l "$OUT/build/kernel.elf"
