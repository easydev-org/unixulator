#!/usr/bin/env bash
# build_payloads.sh — rebuild the two guest-side payload ELFs embedded by build.rs.
# The server is pure Rust; these are guest programs (a vDSO and an LD_PRELOAD
# fast-path library) that only exist to be mapped into Linux guests. Their
# prebuilt blobs are committed so the normal build needs no C toolchain.
set -eu
cd "$(dirname "$0")/.."
gcc -O2 -fPIC -fno-stack-protector -fno-asynchronous-unwind-tables -nostdlib -shared \
    -Wl,-soname,linux-vdso.so.1 -Wl,--hash-style=both -Wl,--version-script=vdso/vdso.map \
    -Wl,-z,now -o vdso/vdso.bin vdso/vdso.c
gcc -O2 -fPIC -fno-stack-protector -fno-asynchronous-unwind-tables -nostdlib -shared \
    -Wl,-soname,libeasyfast.so -Wl,--hash-style=both -Wl,--version-script=fastlib/fastlib.map \
    -o fastlib/fastlib.so fastlib/fastlib.c
ls -l vdso/vdso.bin fastlib/fastlib.so
