# Findings: running Go / foreign-OS binaries under unixulator

Measured on a Linux host (x86_64), unixulator built from `main`.

## Summary matrix

| guest / binary kind | native mode (Linux host ptrace) | translate mode | notes |
|---|---|---|---|
| **Linux Go app** (CGO=0) | ✅ runs | ✅ runs | `tests/go-apps.sh` (hello/goroutines/file+json/sha256) |
| **Linux static ELF** (C, busybox, sqlite) | ✅ | ✅ | `tests/heavy.sh`, `tests/busybox.sh` |
| **Linux dynamic ELF** (python/git/bash) | ✅ | n/a | `tests/dynamic.sh`, `tests/toolchain.sh` |
| **freestanding FreeBSD/NetBSD/OpenBSD/DragonFly/Solaris/illumos** ELF | n/a (host rejects OSABI) | ✅ translated | `tests/multi-os.sh` — write(4)/exit(1) per 4.4BSD/SVR4 |
| **Go app built for FreeBSD/NetBSD/OpenBSD/DragonFly/Solaris/illumos** | ✗ crash | ✗ crash | see below |

Result: **`tests/multi-os.sh` → MULTI_OS_PASS 7/7** (all seven Unix guest ABIs translate
`write`+`exit`), and **`tests/go-apps.sh` → GO_APPS_PASS 4/4** (real Linux Go apps).

## Why foreign-OS *Go* binaries crash (the honest boundary)

A Go binary built with `GOOS=freebsd` (or netbsd/openbsd/dragonfly/solaris/illumos) does
`execve` fine on Linux (the ELF loads), then **SIGSEGVs before issuing a single syscall**:

```
$ strace -f ./hello_freebsd
execve("./hello_freebsd", ...) = 0
--- SIGSEGV {si_addr=NULL} ---
+++ killed by SIGSEGV +++
```

Cause: the Go runtime's startup reads **OS-specific `auxv`/stack layout** (e.g. FreeBSD's
`AT_*`/`__sysctl` conventions, different `argc`/`argv`/`auxv` ordering) that the **Linux
kernel does not produce**. The crash is in *userland, before the first syscall*, so ptrace
(syscall trap) never fires and unixulator cannot intervene.

This is **not** a syscall-translation gap — it is a *process-startup ABI* gap between the
guest's C runtime and the host kernel. The same reason glibc-static binaries are tied to a
host ABI.

Contrast a **freestanding** FreeBSD binary (no libc, jumps straight to `syscall`): it has
no auxv dependency, reaches `write` immediately, and unixulator **traps and translates it**
(prints the string, exits 0). That is what `tests/multi-os.sh` proves.

## How to actually run foreign-OS *Go* apps — the paths that work

1. **Matching-OS host.** Run the FreeBSD Go binary on a FreeBSD host: its runtime startup
   matches, and a FreeBSD-host ptrace backend (same code, `cfg(target_os=freebsd)`) traps
   the syscalls. unixulator's guest tables are host-neutral.
2. **easyos self-loading backend.** easyos's `elf.rs` ignores the OSABI byte and loads
   PT_LOAD segments itself, so it *can* spawn a foreign ELF — but the guest's own runtime
   startup still needs the easyos kernel to present a compatible initial stack/auxv, or a
   startup shim. (Tracked with the easyos backend work.)
3. **Rebuild to the host's ABI.** If the goal is "the app's functionality on easyos",
   rebuild with `GOOS=linux` — the Go *source* is portable; only the prebuilt binary's
   startup ABI is the issue.

## Conclusion

unixulator **is** a working multi-guest syscall translator: seven Unix ABIs translate at
runtime (multi-os 7/7), and real Go/C applications run (go-apps 4/4, heavy 7/7, …). The
remaining "foreign-OS Go binary" case is a **runtime-startup ABI** problem, fixable by a
matching host, the easyos self-loader + startup shim, or rebuilding the app — not by the
syscall layer.
