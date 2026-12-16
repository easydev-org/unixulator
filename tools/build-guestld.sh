#!/usr/bin/env bash
# build-guestld.sh — build tools/guestld2.c for a given guest ABI.
#
# guestld2 is a freestanding loader stub that runs as `unixulator --translate
# --guest <os> guestld2 <go-elf>`. It maps a dynamic (libc-linked) Go binary's
# PT_LOADs at their fixed vaddrs, binds JUMP_SLOT relocs to a built-in syscall-only
# libc shim, sets %fs, and jumps to the Go entry — from then on the whole Go
# runtime's syscalls carry the guest's numbers and unixulator translates them.
#
# Usage: build-guestld.sh <guest> <out>
#   guest ∈ openbsd | illumos | solaris
# Syscall numbers below come from each OS's <sys/syscall.h> (the numbers
# unixulator's per-guest table maps).
set -eu
HERE="$(cd "$(dirname "$0")" && pwd)"
guest="${1:?guest}"; out="${2:?out}"
src="$HERE/guestld2.c"
base="-static -nostdlib -no-pie -O2 -fno-builtin -fno-stack-protector -Wl,-Ttext-segment=0x10000000"
# MMAP flags: MAP_ANON (PRIV|anon |FIXED shared 0x10)
case "$guest" in
  openbsd)
    # openbsd: write=4 read=3 open=5 close=6 mmap=197 pread=173 exit=1 clock=87
    # MAP_ANON=0x1000 MAP_PRIVATE=2 MAP_FIXED=0x10
    gcc $base -DG_WRITE=4 -DG_READ=3 -DG_OPEN=5 -DG_CLOSE=6 -DG_MMAP=197 \
      -DG_PREAD=173 -DG_EXIT=1 -DG_CLOCK=87 -DG_FSTAT=53 \
      -DG_MAP_ANON=0x1002 -DG_MAP_PRIV=0x2 -DG_MAP_FIXED=0x10 \
      -o "$out" "$src" 2>/dev/null
    ;;
  illumos|solaris)
    # illumos/solaris canonical numbers (sys/syscall.h): write=4 read=3 open=5
    # close=6 mmap=115 pread=173 exit=1 clock_gettime=191 fstat=28 openat=68.
    # MAP_ANON=0x100 MAP_PRIVATE=2 MAP_FIXED=0x10
    gcc $base -DG_WRITE=4 -DG_READ=3 -DG_OPEN=5 -DG_CLOSE=6 -DG_MMAP=115 \
      -DG_PREAD=173 -DG_EXIT=1 -DG_CLOCK=191 -DG_FSTAT=28 \
      -DG_MAP_ANON=0x102 -DG_MAP_PRIV=0x2 -DG_MAP_FIXED=0x10 -DG_PTHREAD4 \
      -o "$out" "$src" 2>/dev/null
    ;;
  *) echo "unknown guest: $guest" >&2; exit 2 ;;
esac
