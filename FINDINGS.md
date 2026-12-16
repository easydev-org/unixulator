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

## Progress on foreign-OS *Go* binaries (2026-12 second pass)

With four fixes the FreeBSD Go binary now executes its **entire runtime startup** (it
previously SIGSEGV'd on instruction 2, before any syscall). Verified chain of fixes:

1. **Entry convention** — FreeBSD's Go `_rt0` reads `argc` via `%rdi` = initial stack
   pointer; Linux leaves `%rdi` undefined (0). The ptrace backend now sets `%rdi = %rsp`
   at the exec stop for external guests (`--translate --guest <non-linux>`).
2. **sysarch(165) SET_FSBASE -> arch_prctl(SET_FS)** — Go's `settls` uses FreeBSD
   sysarch; mapped to Linux `arch_prctl` via the new `Action::Syscall(nr,args)` that
   re-issues the guest's own syscall under a different number.
3. **CF-sensitive syscall result** — FreeBSD's Go stub does `syscall; jae ok` (carry
   flag). Our suppressed-return path used an invalid syscall number which made Linux
   set CF; now we use a valid no-op (`getpid`) and clear CF at the exit stop, so the
   stub sees success.
4. **mmap ABI** — FreeBSD MAP_ANON=0x1000 (Linux 0x20), fd=-1; re-issued as Linux
   mmap(9) with converted flags. Plus identity/time syscalls (getpid/uid/gid,
   clock_gettime, getrandom) mapped to their Linux equivalents.

Result — the FreeBSD Go binary now prints a **real Go runtime diagnostic** instead of
SIGSEGV:
```
runtime: failed to create new OS thread (have 2 already; errno=11)
fatal error: newosproc
  runtime.newosproc /usr/lib/go-1.26/src/runtime/os_freebsd.go:228
```
i.e. it got through `runtime.args` -> `osinit` -> `schedinit` -> signal setup ->
`checkfds` (fd 0/1/2 all verified) -> `runtime.main` running as goroutine 1, and stops at
**`thr_new` (thread creation)**.

### The remaining blocker: thr_new -> clone
Go's `newosproc` calls FreeBSD `thr_new`(455) with a `thrparam{start_func,arg,stack_*,
tls_*,child_tid,parent_tid}` to start another M. Mapping this to Linux `clone` requires
CLONE_VM|THREAD|SETTLS|... plus a trampoline that calls `start_func(arg)` from the new
stack — and TLS setup. It is the one substantial syscall left for FreeBSD Go; faking it
(return 0 / EAGAIN) either deadlocks (no real thread to wake the runtime) or aborts
cleanly. This is why the honest current endpoint is the `newosproc` fatal above.

Everything up to thread creation works; a correct `thr_new` (or running with a
single-threaded Go build) is the next step. The same entry/ABI machinery applies to
netbsd/openbsd/dragonfly/solaris/illumos, whose Go runtimes use their own entry
conventions and must be handled analogously (FreeBSD was done first as the reference).

## Per-OS Go status (2026-12 third pass)

| GOOS | how far it gets | remaining work |
|---|---|---|
| linux  | **runs** (native) | — |
| freebsd | **runs end-to-end** (`hello from Go` / args / rc=0, 15/15) | — |
| netbsd | runs runtime init up to `runtime.newosproc` | `_lwp_create(309)` (ucontext{mcontext}) -> clone |
| openbsd | crashes at entry (0 syscalls) | OpenBSD entry/auxv convention |
| dragonfly | reaches `set_tls_area(472)` then stops | map set_tls_area -> arch_prctl(SET_FS) |
| solaris/illumos | crashes at entry (0 syscalls) | SVR4 entry/auxv convention |

Mechanism proven on FreeBSD now generalizes: NetBSD needed only `_lwp_setprivate(317)
-> arch_prctl(SET_FS)` and `__sysctl(202)` (return ncpu=1/pagesize=4096) to reach the
exact same thread-creation barrier FreeBSD had. DragonFly needs the analogous
`set_tls_area -> arch_prctl`. OpenBSD/Solaris/illumos pass entry args differently and
must be handled like FreeBSD's `%rdi=%rsp` fix but for their own conventions.

The remaining work per OS is a bounded set of syscall-number + struct-layout mappings
(the exact kind already done for FreeBSD: entry convention, TLS-set syscall, identity/
time mapper, and thread-create -> clone). No architectural blocker remains; FreeBSD is
the complete reference implementation.
