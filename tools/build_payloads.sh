#!/usr/bin/env bash
# build_payloads.sh — rebuild the two guest-side payload ELFs embedded by build.rs.
# P3.2: both are now `#![no_std]` Rust (guest/vdso, guest/fastlib) compiled with
# rustc --target x86_64-unknown-none and linked as shared objects by ld with
# the version scripts.  The prebuilt blobs are committed so a normal build needs
# no extra toolchain beyond rustc/ld.
set -eu
cd "$(dirname "$0")/.."
OUT="${PAYLOAD_OUT:-$PWD}"
mkdir -p "$OUT"
TMP="${TMPDIR:-/tmp}/ux_payloads"; mkdir -p "$TMP"

rustc --edition 2021 --crate-type staticlib -C panic=abort -C opt-level=2 \
    -C relocation-model=pic --target x86_64-unknown-none \
    -o "$TMP/vdso.a" guest/vdso/lib.rs
ld -shared -nostdlib --version-script=vdso/vdso.map -soname linux-vdso.so.1 \
   --hash-style=both -z now --build-id=none --gc-sections \
   -u __vdso_clock_gettime -u __vdso_gettimeofday -u __vdso_time \
   -u __vdso_clock_getres -u __vdso_getcpu \
   -o "$OUT/vdso/vdso.bin" "$TMP/vdso.a"

rustc --edition 2021 --crate-type staticlib -C panic=abort -C opt-level=2 \
    -C relocation-model=pic --target x86_64-unknown-none \
    -o "$TMP/fastlib.a" guest/fastlib/lib.rs
ld -shared -nostdlib --version-script=fastlib/fastlib.map -soname libeasyfast.so \
   --hash-style=both --build-id=none --gc-sections \
   -u getpid -u getppid -u gettid -u getuid -u getgid -u geteuid -u getegid \
   -u getpgrp -u getpgid -u sched_getcpu -u getpagesize -u uname -u getrlimit \
   -u sched_yield \
   -o "$OUT/fastlib/fastlib.so" "$TMP/fastlib.a"

ls -l "$OUT/vdso/vdso.bin" "$OUT/fastlib/fastlib.so"
