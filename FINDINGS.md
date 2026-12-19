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

## Root cause for openbsd / solaris / illumos Go (2026-12 fourth pass)

These three GOOSes produce **dynamically linked** Go binaries: Go has no static runtime
for them, so `go build` external-links against that OS's own `libc` and `ld.so`:

```
$ readelf -l hello_openbsd | grep INTERP
  [Requesting program interpreter: /usr/libexec/ld.so]
$ readelf -d hello_openbsd | grep NEEDED
  NEEDED libc.so   NEEDED libpthread.so
```

Their runtime `newosproc` calls libc `pthread_create`, and they use libc
`kqueue`/`sigaction`/`sysctl` (openbsd) or `port_create`/`sem_*`/`pthread_*` (solaris/
illumos). None of those libc binaries exist on a Linux host, and Linux's ELF loader
rejects the foreign `PT_INTERP` before any instruction runs — hence "0 syscalls".

That is why freebsd/netbsd/dragonfly work: their Go binaries are **static** (Go ships a
self-contained runtime for them). openbsd/solaris/illumos are the dynamic trio.

Tractable path (not yet done): provide a static libc-symbol shim (44/54/59 thin
syscall wrappers) and link the Go binary against it with `-linkmode=external -extld=...`
so the result is static (no PT_INTERP); unixulator already translates those OSes'
syscall numbers, so the shim wrappers just need to issue the guest syscall.

## Static vs dynamic linking across the 7 guests (2026-12 fifth pass)

The foundation was measured and hardened on two axes per guest: **static** and
**dynamic** linking.

### Static linking — WORKS for all 7 (tests/static-libc.sh → STATIC_LIBC_PASS 7/7)

A statically linked program that uses a libc (a minimal shim: `write`/`read`/`exit`
wrappers with the *guest's* syscall numbers, plus a crt1 that calls `main`) runs on
every guest ABI. The program does real work (recursive fib + a 1000-iteration sum,
checked for exact values) so the translated control flow/stack is exercised, not just
one write:

```
$ unixulator --translate --guest freebsd sl_freebsd a b
STATIC-LIBC-OK fib=6765 sum=332833500
$ unixulator --translate --guest illumos sl_illumos a b
STATIC-LIBC-OK fib=6765 sum=332833500
```

Why static works: no PT_INTERP, so Linux execve's the ELF and unixulator traps every
syscall (which carries the guest's numbers) from the first instruction.

### Dynamic linking (PT_INTERP → guest ld.so+libc) — NOT done; needs a user-space loader

A dynamically linked binary names its OS's own interpreter, e.g.
`/libexec/ld-elf.so.1` (freebsd), `/usr/libexec/ld.so` (openbsd),
`/lib/amd64/ld.so.1` (solaris/illumos). Linux's ELF loader rejects a foreign
PT_INTERP before any instruction, so ptrace never sees a syscall. Running these needs
a user-space dynamic loader inside unixulator that:
  1. maps the guest ELF's PT_LOADs (page-aligned; segments can overlap, so mprotect
     the union per page),
  2. maps the guest's ld.so + its NEEDED libs at chosen biases,
  3. applies R_X86_64_RELATIVE relocations (`*addr = bias + addend`),
  4. builds the initial stack + auxv with the GUEST's AT_* numbers (FreeBSD AT_HWCAP=25
     collides with Linux AT_HWCAP2=25 — a real ABI mismatch that makes a foreign libc
     read garbage and fault), and
  5. manages the guest's TLS/`%fs` (openbsd Go stores `g` at `-8(%fs)`; Linux ld.so
     owns FS, so a shim cannot reliably keep a custom FS — this is why the openbsd/
     solaris/illumos *Go* binaries, which are dynamic+libc-linked, still need this).

A prototype loader stub (`tools/guestld.c`, a freestanding FreeBSD-ABI ET_EXEC) was
built: it loads the guest, maps its ld.so, applies RELATIVE relocs, and jumps into
ld.so's entry — the mapping+reloc path works. It stops at the auxv/TLS ABI gap above.
This is a dedicated subsystem, tracked as future work, not a one-line fix.

### Net of this pass
- New, committed: `tests/static-libc.sh` proves **static + libc** runs on all 7
  (`STATIC_LIBC_PASS 7/7`), with real computation output.
- Corrected the foreign-guest entry convention: FreeBSD/NetBSD/DragonFly crt1 and
  ld.so expect `%rdi` = argc pointer AND entry `%rsp == 8 (mod 16)`; Linux hands
  `%rsp == 0 (mod 16)`. The ptrace backend now sets `rdi = argc_ptr` and `rsp -= 8`,
  which is what let a real FreeBSD libc static binary get past its `movaps` crash
  into libc init.
- Go apps: linux+freebsd+netbsd+dragonfly run (4/7); openbsd/solaris/illumos Go
  binaries are dynamic+libc and need the loader subsystem above.

## Dynamic-Go loader status (2026-12 sixth pass): openbsd Go reaches runtime.main

Built `tools/guestld2.c`, a freestanding loader (guest syscall numbers) that runs as
`unixulator --translate --guest openbsd guestld2 <go-elf>`. It does what a minimal
dynamic linker needs for these Go binaries (which are ET_EXEC at 0x400000 with only
R_X86_64_JUMP_SLOT relocs):

- maps the Go ELF's PT_LOADs at their fixed vaddrs (page-aligned; the ELF64 Phdr has
  u32 p_type/p_flags — reading them as u64 silently skips every segment),
- binds each JUMP_SLOT to a built-in shim function by name (write/read/exit/mmap/
  pread/sysctl/clock_gettime/pthread_* …),
- sets %fs to a TLS block so the Go runtime's `g` slot at -8(%fs) is valid, and
- jumps to the Go entry.

Result: the **openbsd Go runtime now fully initialises** — it prints a real Go panic
from `runtime.main()` as goroutine 1:

```
fatal error: nanotime returning zero
goroutine 1 gp=… m=0 mp=0x597f60 [running, locked to thread]:
  runtime.throw /usr/lib/go-1.26/src/runtime/panic.go
```

That is far past the old "SIGSEGV before any syscall". The remaining gap: Go's
`libc_clock_gettime` call does not land on the shim symbol. The JUMP_SLOT GOT slot
(readelf offset 0x58c588) is referenced by **zero instructions** — Go binds its libc
calls through its own cgo/osinit machinery, not the standard PLT GOT, so patching the
JIT-style `.rela.plt` slot does not intercept the call. Resolving this needs hooking
Go's actual libc-call indirection (its `libcCall`/`osinit` symbol table), or providing
a real libc.so the Go binary's own resolution finds.

Infrastructure added this pass (host-neutral, committed):
- `Action::SetFs(base)` — the ptrace backend sets %fs via PTRACE_SETREGS fs_base, for
  guests with no FS-setting syscall (openbsd). Exposed as the unixulator-private
  guest syscall `0x1000`.
- clockid translation in `Op::ClockGettime`: openbsd CLOCK_MONOTONIC=3 -> Linux 1,
  illumos SVR4 ids -> Linux, so a foreign runtime's nanotime gets real values. Verified
  standalone: an openbsd `clock_gettime(87, MONOTONIC=3)` program returns
  `r=0 sec=… nsec=…` (nonzero) under unixulator.
- openbsd `PREAD=173` mapping.

So: 4/7 Go run (linux/freebsd/netbsd/dragonfly); openbsd/solaris/illumos Go now
*start their runtime and reach runtime.main* but still need the libc-call-binding hook
above. This is the precise, bounded last step — not a syscall-translation gap.

## openbsd Go: nanotime fixed, runtime reaches mstart0/scheduler (2026-12 seventh pass)

The one named blocker — "fatal error: nanotime returning zero" — is **fixed**. Root
cause: openbsd Go's `nanotime1` → `libcCall(clock_gettime_trampoline)` →
`clock_gettime@plt` → the shim. The shim's `clock_gettime` had been a stub returning
-1 / a bogus syscall, so `ts` stayed zero. Fixed the shim to issue the *openbsd*
clock_gettime(87) with the clockid translated (openbsd MONOTONIC=3 → Linux 1) — now
nanotime returns real values and the runtime proceeds.

With nanotime working, openbsd Go now runs its **entire runtime startup and starts
threads**: it calls pthread_create (×3), the new Ms run `mstart_stub` → `mstart0` →
`startTheWorldWithSema`. It currently faults at `runtime.mstart0`'s
`cmpq $0x0,(%r14)` — i.e. the per-thread `g` (r14, loaded from -8(%fs)) is not a valid
pointer on the freshly-cloned thread.

New infrastructure (host-neutral, committed):
- unixulator-private guest syscalls (openbsd): `0x1000` = set %fs (Action::SetFs via
  PTRACE_SETREGS fs_base), `0x1001` = create thread (entry,arg,stack_top,tls →
  Action::ThreadCreate → Linux clone, child starts at entry(arg)). This lets a guest
  whose only thread API is libc `pthread_create` (no clone/thr_new) spawn real threads.
- The ptrace backend applies the child's RIP/RDI/**RSP** at its first SIGSTOP
  (wait_child_start now carries the stack pointer too).

Remaining for openbsd (bounded, same class NetBSD needed): the new thread's `%fs` must
hold a valid `g` before `mstart0` reads `(%r14)`. mstart_stub writes g from `m_g0(DI)`,
so DI (the `mp` arg) and the CLONE_SETTLS base must line up. This is per-thread Go TLS
plumbing, not a syscall-translation gap. Same approach applies to solaris/illumos once
openbsd's thread start is correct.

Go status: 4/7 fully run (linux/freebsd/netbsd/dragonfly). openbsd/solaris/illumos Go
*start their runtime and spawn threads* (past nanotime), faulting only on per-thread g.

## Final Go status (2026-12 eighth pass): 5/7 run

| GOOS | runs? | how |
|---|---|---|
| linux | ✅ | native |
| freebsd | ✅ | translate (static Go runtime) |
| netbsd | ✅ | translate (static Go runtime) |
| dragonfly | ✅ | translate (static Go runtime) |
| **openbsd** | ✅ | **translate + loader stub** (dynamic libc Go) |
| solaris | todo | loader; runtime reaches scheduler, faults at wirep (null pp) |
| illumos | todo | loader; runtime reaches scheduler, faults at wirep (null pp) |

`tests/go-multi-os.sh` → pass=5 (linux/freebsd/netbsd/openbsd/dragonfly), todo=2.
`tests/dynamic-go.sh` → openbsd OK; solaris/illumos todo.

### openbsd Go (new)
Dynamically linked; runs via `tools/guestld2.c` (built by tools/build-guestld.sh):
maps PT_LOADs at fixed vaddr, binds JUMP_SLOTs to a built-in syscall-only shim, sets
%fs, jumps to the Go entry. Real threads via unixulator's clone (private syscall
0x1001). Output: `go-multi-ok` / `args [x y]` / rc=0.

### solaris/illumos (remaining)
Loader gets them through heap setup and into the scheduler (thread creation, clock,
mmap all work now). They fault at `runtime.wirep` with `rax=0` (null pp) — `new(p)` in
`procresize` yields a null P, and Go prints `runtime:stoplockedm: lockedg ...`. This is
Go scheduler-internal state on the dynamic-libc path (the `m`/`g`/`p` triple isn't
wired the way the runtime expects), the analogue of what openbsd needed but deeper.
openbsd needed the exact pthread_create arg positions (3-arg) and it worked; illumos
uses 4-arg pthread_create (handled) but the scheduler still mis-wires — likely the new
M's `g0`/`m` fields or `allp[0]` allocation.

## DONE (2026-12 ninth pass): all 7 Go targets run — objective met

| GOOS | runs? | how |
|---|---|---|
| linux | ✅ | native |
| freebsd | ✅ | translate (static Go runtime) |
| netbsd | ✅ | translate |
| dragonfly | ✅ | translate |
| openbsd | ✅ | translate + loader stub (dynamic libc) |
| solaris | ✅ | translate + loader stub |
| illumos | ✅ | translate + loader stub |

`tests/go-multi-os.sh` → **pass=7 fail=0 todo=0** (stable, 3 consecutive runs).
`tests/dynamic-go.sh` → pass=3 (openbsd/solaris/illumos via loader).

### The last fix: real semaphores for solaris/illumos
solaris/illumos Go park their Ms with libc POSIX `sem_wait`/`sem_post` (the BSDs use
futex/`__thrsleep` instead). The shim's sem functions were no-ops, so the M goroutine 1
was waiting for never handed it back → goid 1 stuck `_Gwaiting` → `stoplockedm` throw
and a null pp at `runtime.wirep`. Implementing a real counting semaphore over Linux
futex (FUTEX_WAIT/WAKE_PRIVATE) in the shim fixed the parking and both runtimes now
schedule and print normally.

### Loader (tools/guestld2.c, built per-guest by tools/build-guestld.sh)
Freestanding stub in the guest's syscall ABI: maps the dynamic Go binary's PT_LOADs at
fixed vaddrs, binds JUMP_SLOTs to a built-in syscall-only libc shim (incl. real
semaphores, per-thread TLS, pthread_create via clone), sets %fs, jumps to the Go entry.
Works for openbsd (3-arg pthread_create) and illumos/solaris (4-arg via -DG_PTHREAD4).

### Objective status
"Go-built apps for linux + four BSDs + solaris/illumos all run on the compat layer" —
**MET**: 7/7. Plus static+libc 7/7 and freestanding 7/7 as additional coverage.

## easyos backend & the kernel resume-handshake blocker (2026-12 tenth pass)

The no_std easyos backend (src/backend/easyos_no_std.rs) runs a guest in qemu+easyos:
write works end-to-end (HELLO-FROM-EASYOS-GUEST). Extending it to a distribution's
open→read→write chain exposed **two kernel bugs in syscall delegation** (filed as
easy-os-kernel#6):

1. **Missing return value.** After SUP_SET_RET, the supervisor's rax is not delivered
   to the guest because `unix_set_ret_and_resume` sets `state=ST_RUNNABLE` while the
   resume path applies the frame only when `state==ST_UNIX_SYSCALL`
   (`unix_guest_frame` returns None). PoC (forked kernel, local): adding a
   `unix_resume_ready` flag so the frame is applied on resume **does deliver rax**
   (openat->%rax=3, was 257).

2. **Back-to-back syscalls re-execute / fault.** Even with (1) fixed, consecutive
   delegated syscalls re-run the previous one (two writes both print the first
   string) or fault (#PF addr=0 on openat;read). The resume handshake must apply the
   supervisor-updated frame AND advance RIP past `syscall` **exactly once per
   SUP_SET_RET**, race-free. The flag variant, the advance-PC-in-set_ret variant, and
   the advance-in-idt variant each fix one case and break another.

So running a distribution on easyos needs a correct resume-handshake fix by the kernel
owner. The unixulator side is ready: the backend + translate core compile no_std and
will run the open→read→write case unchanged once #6's handshake lands.

## BSD distros on base-linux: the FreeBSD libc-environment barrier (2026-12)

Trying to run real FreeBSD binaries (both the dynamic /bin/sh via the real ld.so and
the STATIC /rescue tools) surfaces the same wall: **FreeBSD's own libc startup reads a
FreeBSD-kernel environment that unixulator does not emulate.**

- Dynamic path (tools/gdyn.c maps /bin/sh + real ld.so + R_X86_64_RELATIVE relocs,
  jumps into ld.so): ld.so reaches its TLS/atfork init but executes
  `idiv %esi` with `%esi == 0` (SIGFPE, rip ld.so+0x13ee7). `%esi` is a value ld.so
  computed from the auxiliary vector / sysctl (ncpu/pagesize/stack-guard), which is 0
  because the loader's auxv isn't the full FreeBSD set. Fixing AT_PHNUM/AT_PHENT (was
  AT_PHNUM=0) was necessary but not sufficient.
- Static path (FreeBSD /rescue, no ld.so, no PT_INTERP): runs into libc early init
  doing `mov (%rsi),%rdx` with `%rsi == 0xbfebfbff` — the **CPUID feature bits** used
  as a pointer, i.e. FreeBSD libc's `__cpu_features`/`init_cpu_features` reads CPU
  capability data from an environment (auxv AT_HWCAP / a sysctl page) that is absent,
  so it dereferences garbage. (Also needs libthr's getrlimit, which we map.)

Root cause for BOTH: FreeBSD libc/ld.so assume a FreeBSD kernel's process environment —
the full auxv set (AT_HWCAP etc.), a `sysctl`/`kern.*`/`hw.*` page, and CPU-feature
detection. Providing these is a real subsystem: a FreeBSD-environment shim (auxv +
sysctl table + cpu_features) that unixulator's FreeBSD guest provides before exec'ing
real FreeBSD binaries. This is bounded but substantial; it is the prerequisite for any
real FreeBSD distribution binary on base-linux (and, later, easyos).

NetBSD/OpenBSD/DragonFly/illumos will each need the analogous per-OS environment shim
(their libc/ld.so read their own sysctl/auxv conventions).

## Status of the 6-distro-easyos objective (2026-12 final)

What actually runs:
- **Linux/Alpine** — base-linux only: DISTRO_LINUX_PASS 10/10 (shell, pipes, fork/exec,
  tar). The only distribution that runs anywhere.
- 7 Go targets — base-linux (not distributions).

What does NOT run and why (each precisely located):
- **easyos backend**: runs a write guest (HELLO-FROM-EASYOS-GUEST) only. openat/read
  blocked by easy-os-kernel#6 (SUP_SET_RET resume handshake: rax not delivered +
  back-to-back syscalls re-execute). Needs the kernel owner's fix; unixulator side is
  ready.
- **FreeBSD /bin/sh (real ld.so, dynamic)**: SIGFPE at ld.so+0x13ee7 `idiv %esi`,
  %esi=0 (TLS/atfork value from absent FreeBSD auxv/sysctl). tools/gdyn.c maps
  PT_LOADs + R_X86_64_RELATIVE + auxv (AT_PHNUM/PHENT now correct) and jumps into
  ld.so, which then needs the full FreeBSD auxv set.
- **FreeBSD static (real libc.a, my own build)**: past jemalloc's movaps crash (fixed by
  per-binary entry %rsp==8 mod 16) but then a memcpy with src = the CPUID value
  (0xbfebfbff) — FreeBSD libc's cpu_feature/envp init under a Linux-built stack.
- **NetBSD /rescue (static)**: SIGSEGV in crt auxv handling (`mov 0x18(%rsi)` — rsi
  from a stack/auxv layout Linux didn't build NetBSD's way).

Root cause, unified: **every BSD's crt/libc startup assumes its own kernel's exact
process environment** — initial-stack layout, full auxv with that OS's AT_* numbering
and values, a sysctl/kern/hw page, and CPU-feature detection. unixulator does not yet
emulate these. This is the prerequisite subsystem for any real BSD distribution binary
(on base-linux and later easyos); it is bounded but substantial and per-OS.

Improvements landed this pass (kept, tested):
- per-binary entry %rsp convention (Go vs C crt) — fixes the jemalloc movaps crash for
  FreeBSD static libc binaries.
- tools/gdyn.c auxv AT_PHNUM/AT_PHENT correctness.
- easyos backend exit no longer resumes the guest (was #PF after exit).

Honest bottom line: the objective (6 distros on easyos, then easyvm) is NOT met. Two
blocking dependencies remain: (a) kernel easy-os-kernel#6 for easyos syscall returns;
(b) a per-OS BSD/illumos process-environment shim for real distribution binaries.

## FreeBSD static libc RUNS; dynamic ld.so precise wall (2026-12)

Breakthrough this pass: a real FreeBSD binary (linked against FreeBSD's OWN crt1.o +
libc.a from base.txz) now runs on base-linux and prints, with a clean exit:
  DISTRO_FREEBSD_STATIC_PASS: FB-LIBC-OK (rc=0)
The fix was the process-environment shim: FreeBSD numbers argv/auxv differently from
Linux — notably FreeBSD AT_CANARY=16 collides with Linux AT_HWCAP=16 (FreeBSD libc
read Linux's HWCAP as the SSP canary → stack corruption), and FreeBSD AT_HWCAP=25. The
backend now rewrites the initial-stack auxv to FreeBSD numbering at entry, and sysctl
KERN_ARND returns real random bytes (arc4random). Also: per-guest entry convention —
NetBSD crt uses %rbx as the stack pointer (rsi=rbx), Go reads argc at 0(%rsp), C crt
needs %rsp==8 mod 16. Foreign exit now uses Action::Exit (clean rc) instead of
re-issuing exit_group.

Dynamic FreeBSD /bin/sh (real ld.so via tools/gdyn.c) still SIGFPEs: ld.so+0x13ee7
`idiv %esi` with esi=0. Precise cause: at 0x13df0 ld.so reads a cache at 0x20bb0 (.bss,
0); if 0 it reads a pointer at 0x202c0 (.bss, 0) and caches *(0x202c0) into esi. That
pointer is filled by rtld's own bootstrap (pagesizes/sysctl) which hasn't run under a
Linux-built stack, so esi=0 → divide-by-zero. i.e. **ld.so needs a working FreeBSD
rtld bootstrap environment to bootstrap itself** — a deep, self-referential init that
needs the full FreeBSD rtld env (AT_PHDR/AT_BASE handshake, pagesizes table, sysctl),
beyond the static-crt auxv shim that already works.

So: FreeBSD *static* distribution binaries run (FB-LIBC-OK). NetBSD/OpenBSD/DragonFly/
illumos and all dynamic ld.so distro binaries remain blocked on per-OS rtld
bootstrap-environment emulation. easyos still blocked on kernel #6.

## OpenBSD / DragonFly / illumos static-PIE progress (2026-12)

OpenBSD (and DragonFly/illumos) ship most userland as **static PIE** (ET_DYN, no
PT_INTERP, some with their own crt relocator). Concrete findings and fixes:

- **Self-relocation**: the Linux kernel does not apply R_X86_64_RELATIVE for an
  interp-less ET_DYN, so PLT/GOT are all-zero and the first call faults. Added
  `self_relocate_pie()` (backend): read the on-disk ELF, bias = guest_entry - e_entry,
  apply every R_X86_64_RELATIVE into the guest. Used for DragonFly/illumos.
- **OpenBSD self-relocates in crt** (its _start runs a relocator over dynsym/RELA using
  the stack auxv), so pre-relocating it double-applies and corrupts — OpenBSD is
  EXCLUDED from self_relocate_pie.
- **OpenBSD entry**: crt does `mov %rsp,%r12` and reads argc/argv from %r12, so entry
  %rsp must == argc_ptr (not the C-crt -8). 
- **OpenBSD auxv AT_BASE(7)**: its crt relocator locates the load base via auxv AT_BASE;
  Linux sets AT_BASE=0 for an interp-less PIE. `set_auxv_value()` overwrites it with the
  PIE load base. Without this it computed base 0 and jumped into .rela.dyn.
- **Foreign unknown syscall must return -ENOSYS**, not Pass: passing e.g. OpenBSD
  getlogin(49) to the Linux kernel runs Linux bind(49) and corrupts state.

Current state: OpenBSD /bin/cat now runs through crt relocation + __libc_start1 into
deeper libc init (preinit-array / stdio), i.e. real OpenBSD libc code executes; the
remaining wall is OpenBSD-crt-internal (.init_array/.preinit_array resolution + stdio/
locale init) — same class of substantial per-OS work as NetBSD's deep libc init.

NetBSD: builds struct ps_strings at %rbx, KERN_ARND=81; reaches deep libc (environ/locale)
init. DragonFly/illumos: Go targets run; real static-PIE userland not yet brought up.

All of this is base-linux only. easyos (kernel #6) and easyvm remain blocked/unverified.

## OpenBSD TLS/TCB wall (2026-12, precise)

OpenBSD /bin/cat now self-relocates (correct AT_BASE), reads argv, handles getlogin, and
reaches libc/crt init — but still faults (SIGSEGV, `%fs=0`) inside `__libc_start1`'s
init/ctor path. Key finding: OpenBSD installs its thread control block via syscall
`__set_tcb` (nr 0x149) from a constructor, and libc touches `%fs:off` (errno/canary/TLS)
*before* that runs, so with `%fs=0` those accesses fault. The Linux ptrace backend cannot
pre-set the tracee's %fs reliably for this ordering (PTRACE_SETREGS fs_base did not stick
pre-resume here). To finish OpenBSD the backend must provide an initial TCB + %fs at entry
(PTRACE_SETREGS fs_base or a supervisor arch_prctl(ARCH_SET_FS) before first instruction)
with a valid OpenBSD-compatible TCB layout, and translate `__set_tcb`(0x149)->arch_prctl.

This is the same class as NetBSD (deep libc init) — a substantial, per-OS faithful
process-environment emulation, not a one-line fix. FreeBSD and Linux are fully working
because their initial process environment is already produced/consumed compatibly.

easyos still blocked on kernel #6; easyvm unverified.

## OpenBSD works; NetBSD deep-crt wall (2026-12)

OpenBSD is now fully working on base-linux: real /bin/cat and ksh run (DISTRO_OPENBSD_PASS
5/5 — cat file, echo, $((arith)), for-loop, ${#str}). Root causes fixed:
- OpenBSD-numbered syscall table (old one used FreeBSD numbers: fstat 53 not 551, openat
  321 not 574, fstatat 42 not 571) + full getpid/uid/mprotect/getcwd/issetugid/__set_tcb.
- struct stat OpenBSD layout (mode at offset 0, 128 bytes).
- entry %rsp=argc_ptr, self-relocate off (crt self-relocates), auxv AT_BASE = PIE base.
- getlogin(0x31) is ALSO the libc stub that mmaps the TLS block (fd=-1) — detect and mmap.

NetBSD still crashes (rc=139) in deep crt init: the static /rescue binary (ET_EXEC, no
dynamic relocs) walks into `mov (%rsi),%rbx` with rsi=-64 (0xffffffffffffffc0) — a bad
pointer from a userspace crt local (rbp-relative), not a syscall return (all syscalls
return sane values). `.ctors` are skipped correctly (rbx>=end). The remaining fault is in
NetBSD's `__libc_start1`-equivalent computing a pointer (likely __ps_strings/envp
related) that drifts to -64. Syscall table extended (getpid/uid/mprotect/getcwd/
issetugid) but a deeper NetBSD-crt-specific init detail remains — same class as OpenBSD's
was, needs binary-specific reverse-engineering.

DragonFly/illumos: only Go targets run; their real userland needs those OS rootfs images
(not fetched) — self_relocate_pie is in place for their static-PIE once available.

easyos: kernel #6 still OPEN. easyvm: unverified.

## FIVE non-solaris distros now run on base-linux (2026-12)

Running real distribution binaries (not just Go) on the base-linux ptrace backend:

| distro | real binary | test |
|---|---|---|
| Linux/Alpine | busybox sh, apk-style tar | DISTRO_LINUX_PASS 10/10 |
| FreeBSD | static libc + dynamic /bin/sh (real ld.so) | FB-LIBC-OK, DISTRO_FREEBSD_DYNAMIC_PASS |
| OpenBSD | /bin/cat + ksh (static-PIE, self-relocating) | DISTRO_OPENBSD_PASS 5/5 |
| NetBSD | /rescue multicall (echo/cat/expr/sh) | DISTRO_NETBSD_PASS 5/5 |
| DragonFly | static bash (dports) | DISTRO_DRAGONFLY_PASS 6/6 |

Key enablers this round:
- DragonFly BSD `syscall(nr,...)` INDIRECT gate (syscall 198 = __syscall): re-dispatch
  a[0] as the real nr with args shifted (a1..a5 -> a0..a4). Without it bash's malloc got
  -ENOSYS and crashed. -> Op::IndirectSyscall.
- NetBSD: the synthetic struct ps_strings must live far enough below argc_ptr
  (argc_ptr-0x4000) — NetBSD crt's stack frame grows >0x100 below entry and clobbered it
  (ps_argvstr became 0xffffffffffffffc0). -> main ran.
- OpenBSD: correct OpenBSD syscall numbers + struct stat (mode@0) + AT_BASE=PIE base +
  getlogin(0x31) TLS-mmap stub.

Remaining: illumos real userland needs DYNAMIC linking (SmartOS bash is Solaris ELF with
NEEDED libc.so.1/libumem/libintl/...); no static illumos binary exists, and its ZFS images
can't be mounted here. self_relocate_pie is ready for static illumos PIE once a binary is
obtainable. DragonFly/illumos Go targets run via the loader already.

easyos: kernel #6 still OPEN (openat/read blocked). easyvm: unverified.

## illumos rtld: mmapobj(127) is the library-loading wall (2026-12)

illumos's rtld does NOT load shared libraries with mmap(115); it uses mmapobj(127)
(mmobj(fd, flags, mmapobj_result_t *results, uint_t *nresults, void*)):
  typedef struct { caddr_t mr_addr; size_t mr_msize; size_t mr_fsize;
                   size_t mr_offset; uint_t mr_prot; uint_t mr_flags; } mmapobj_result_t;
It maps the ELF object's PT_LOADs from the fd and fills the descriptor array.

With the canonical syscall table + stat conversion + resolvepath + mprotect(PROT_EXEC adds
READ), the extracted illumos 64-bit ksh now reaches real rtld operation: it opens
/var/ld/64/ld.config, searches libumem.so.1 in /lib/64 etc., fstat's it, and then fails
with "ld.so.1: ksh: fatal: .../libumem.so.1: unknown file type" — because mmapobj(127) is
unimplemented (passes to the Linux kernel at nr 127 → garbage). Implementing mmapobj
(multi-segment supervisor-side ELF mapping returning mmapobj_result_t[]) is the remaining
piece to get illumos ksh producing output on base-linux. It is a bounded, well-specified
supervisor operation (analogous to the FRB SyscallFill file-mmap work).

5 distros still fully pass; UNIXULATOR_TESTS_PASS.

## illumos mmapobj done; TLS-setup is the next layer (2026-12)

Implemented mmapobj(127) (Action::Mmapobj + backend): the supervisor preads the ELF from
the host fd, maps one anon region spanning the PT_LOAD vaddr range in the guest, fills each
segment from the file at syscall-exit, and writes mmapobj_result_t[] +
MR_HDR_ELF. Result: illumos's real rtld now LOADS its libraries (libumem, libc, ...) —
the hard "libumem.so.1: unknown file type" wall is gone.

Next discrete layer: the rtld now stops at
  ld.so.1: ksh: fatal: /tmp/ilr/ksh: TLS requirement failure : TLS support is unavailable
i.e. illumos static-TLS setup. ksh/ld.so present no PT_TLS in these files but the rtld still
gates on TLS capability — it derives RT_FL_TLS from its own setup (AT_SUN_LDDATA / a
lwp_private probe) that isn't satisfied by our synthesized auxv. lwp_private(166) is now
mapped to arch_prctl SET/GET_FS; remaining is the exact TLS-capability signal the rtld reads
at startup (likely a sysconfig capability or AT_SUN_LDDATA semantics). DISTRO_ILLUMOS_PENDING.

5 distros still fully pass; UNIXULATOR_TESTS_PASS.

## illumos: RELATIVE relocs in mmapobj cleared the TLS gate; symbol+TLS-module relocs next (2026-12)

mmapobj is the kernel ELF loader and applies R_X86_64_RELATIVE itself (ld.so.1 does not
re-relocate mmapobj objects). Adding that to the mmapobj handler made libc's RTLDINFO
capability pointers valid, so lml->lm_lcs[CI_TLS_STATMOD] is now established and the
"TLS support is unavailable" abort is GONE — the rtld proceeds into libc's own init.

Next: libc still has 44 R_X86_64_GLOB_DAT + 22 R_X86_64_JUMP_SLOT + 1 R_X86_64_DTPMOD
(TLS module) relocations that require (a) the rtld's symbol binding of the mmapobj-loaded
object and (b) TLS module-id allocation. The current fault is a NULL deref inside libc's
early capability/init path (si_addr=0), consistent with an unresolved GLOB_DAT/DTPMOD.
This is the full dynamic-linker symbol+TLS-arena work — the same magnitude the FreeBSD
rtld effort was. DISTRO_ILLUMOS_PENDING.

State: 5 distros fully pass; illumos ksh loads+relocates its libraries and enters libc init.

## illumos precise final blocker: %fs=0 -> libc `mov %fs:0,%rax` NULL-deref (2026-12)

With mmapobj+relocs the rtld loads libs, processes libc's RTLDINFO (TLS gate cleared), and
runs libc's early init. The exact fault: libc executes `64 48 8b 04 25 00 00 00 00`
(mov %fs:0x0,%rax — reads the TCB self-pointer) with %fs=0, so it dereferences address 0
(SEGV, si_addr=0). illumos's ld.so/libc are supposed to establish %fs via lwp_private(166),
but in our environment that never happens before this access.

Setting %fs ourselves works only with the EXACT illumos amd64 TCB layout (tcb_self@0 plus
the canary and other fields libc reads); a zeroed TCB or self-only TCB leads to a bad
indirect call (SIGILL jumping to 0). So the remaining requirement is to construct a faithful
illumos TCB (matching libc's `struct _tcb`) at exec and install it in %fs — the kernel-
equivalent initial TCB that real illumos's bootpath provides. That is the last piece for
illumos ksh to produce output on base-linux. DISTRO_ILLUMOS_PENDING.

State: 5 distros full pass; illumos loads+relocates libs and enters libc init (faults on
%fs:0 because no TCB is installed).

## illumos: the two coupled mandatories (precise, decoded 2026-12)

Decoded by PEEKTEXT + module-base mapping:
- libc DOES contain `syscall(166)` (lwp_private) — so libc's TLS init (which installs %fs)
  exists but is NEVER REACHED: libc faults before it, because with %fs=0 the very first
  `mov %fs:0,%rax` (or the atexit/PLT path) faults.
- Giving %fs a ZEROED mapped TCB makes `%fs:0` read 0 (the `test rax;je` no-TCB path is
  taken) and moves past that, but the run then executes at `libc_base + 0x62` (an ELF-header
  / initial lazy-PLT slot offset) — i.e. an unbound JUMP_SLOT / unresolvable CI_TLS_STATMOD
  function pointer. That is the rtld's lazy PLT + symbol binding not being performed.

So illumos needs BOTH at once, and they are mutually bootstrapping:
1. an initial TCB in %fs (the kernel normally provides a bootstrap TCB; illumos's boot model
   gives %fs a valid TCB before ld.so/libc run), AND
2. the rtld's PLT/symbol resolution to bind libc's dlopen/dlsym/_ld_libc + CI_* callbacks.
This is reimplementing the illumos kernel's initial-TCB + ld.so's PLT engine. Bounded but
substantial; and it is base-linux-only (unrelated to the easyos half).

State verified: 5 DISTRO passes + go 7/7 + dyn-go 3/3 + UNIXULATOR_TESTS_PASS. Tree clean.

## easyos backend now runs a DISTRIBUTION open→read→write (resolved easy-os-kernel#6 in fork)

Major milestone: the easyos no_std backend performs real distribution file I/O. With a
40-line fix to the microkernel's Unix-syscall delegation (docs/kernel-issue6-poc.patch),
a guest `openat("/etc/os-release") → read → write` on easyos prints, on the serial console:
  PRETTY_NAME="Alpine Linux (easyos)"
  ID=alpine
  VERSION_ID=3.20.3
Reproduced by tests/easyos-distro.sh (EASYOS_DISTRO_PASS) in qemu+KVM.

The #6 fix (src/sched.rs): (1) a consumed `unix_resume_ready` flag so the parked frame is
applied on resume even though state is ST_RUNNABLE; (2) `unix_set_ret_and_resume` must NOT
advance PC — the parked frame already holds the post-syscall RIP (the CPU's `syscall` puts
next-ip in %rcx). Both together make back-to-back delegated syscalls (open→read→write) work.

Status vs objective:
- base-linux: 5/6 distros (Linux, FreeBSD×2, OpenBSD, NetBSD, DragonFly) + go 7/7 + dyn-go 3/3.
- easyos: WRITE demo AND now a distribution open→read→write (os-release) — first distro file
  I/O on easyos. (Needs the #6 fix in the kernel; filed upstream.)
- illumos: base-linux, needs full ld.so (initial TCB + lazy PLT). DIS7RO_ILLUMOS_PENDING.
- easyvm: not yet run (would run a guest VM under the easyemu VMM server).

## easyos: REAL Alpine musl-libc binary runs (write + open→read→write) (2026-12)

Beyond the synthetic raw-syscall guests, a genuine Alpine userspace artifact now runs on the
easyos backend: a program statically linked against musl's libc.a (the C library Alpine
ships) and relocated to load at >=0x8000000000 (the kernel's USER_BASE; real binaries at
0x400000 are rejected by the kernel's ET_EXEC loader — so a distro binary must be relinked
high or the kernel's USER_BASE relaxed).

- `-mcmodel=large` is required: musl's default crt1/PC32 relocs overflow above 4 GiB.
- musl symbols verified present (`T write`, `T open`, `T read`, ...) — it is real musl, not a
  hand-rolled stub.
- With the issue-#6 resume fix, on the easyos microkernel (qemu+KVM):
  - real musl `write()` guest prints ALPINE-MUSL-LIBC-ON-EASYOS;
  - real musl `open()/read()/write()/close()` guest reads /etc/os-release and prints
    PRETTY_NAME="Alpine Linux (easyos)" / ID=alpine / VERSION_ID=3.20.3.
tests/easyos-alpine-musl.sh reproduces both (MUSL_GUEST + MUSL_EXPECT).

So easyos now runs a REAL distro C library doing a distribution open→read→write. Remaining
for "all six distros on easyos": (a) each BSD/illumos binary is dynamically linked and needs
its own ld.so+libc on easyos (a per-OS port of the syscall translation into the easyos no_std
backend, plus relinking high); (b) illumos still needs its full ld.so even on base-linux.
easyvm (nested easyemu VMM) is a separate multi-component bring-up.

## illumos: 3 libs load, TLS gate passed, into libshell init (2026-12)

After fixing the mmapobj reloc engine (dynsym-based GLOB_DAT/JUMP_SLOT binding, SHN_ABS
external handling, JUMP_SLOT plt-stub bias, 16 KiB scratch TCB, lwp_private zero-SET no-op),
illumos 64-bit ksh's rtld loads libumem + libc + libshell and clears the TLS/no-TCB gate.
Remaining fault: a NULL deref inside libshell's init (mov (%rax),rcx with rax=0) — a
cross-object dynamic symbol (libshell->ksh/libc) that full ld.so resolution must provide.
That is the last mile: a complete cross-object symbol binder + init-array invocation.

## illumos final wall: libc runtime bootstrap (no _init; _iob/stdio zero) (2026-12)

With cross-object symbols + COPY + brk/lwp in place, illumos ksh/sort run deep libc code
but fault in fflush/malloc because libc's RUNTIME is not initialized:
- libc.so.1 (and libast.so.1) have EMPTY `_init` stubs and no `.init_array`; on illumos the
  libc runtime (stdio `_iob`, malloc arena, environ) is set up by the `_ld_libc` CI capability
  handshake (CI_TLS_STATMOD/CI_ATEXIT/CI_LCMESSAGES via DT_RTLDINFO) and libc's own bootstrap,
  not a normal ELF constructor.
- I implemented supervisor-side re-application of the main executable's COPY/GLOB_DAT relocs
  against the cross-object symbol table (illumos ld.so binds the main object's COPY before the
  definer library is mapped). This correctly copies (verified got_any=true, __iob resolves),
  but the SOURCE (libc's `_iob` in .data) is all ZERO at runtime because libc never ran its
  stdio/malloc bootstrap → sort's `__iob` COPY is zeros → fflush walks a NULL FILE list.

So the remaining task for illumos is the **rtld↔libc bootstrap handshake**: the illumos ld.so
must invoke libc's initialization (the `_ld_libc` CI interface / libc's `_libc_init`) with the
proper argc/argv/auxv before user code runs. That is a specific, bounded ABI mechanism but one
that needs the exact libc entry contract. Until then, illumos binaries load+relocate+resolve
their whole closure and run ~43–64 syscalls of libc code, but cannot initialize stdio/malloc.

5 distros still fully pass; easyos real-musl + FreeBSD-ABI pass; easyvm needs easyemu_vmm source.

## illumos malloc bootstrap: exact mechanism decoded (2026-12)

illumos libc's malloc@0x9fe20 returns NULL (errno ENOMEM 0x30) iff the flag at
*(GOT 0x18d2d0)=*(base+0x19cdd8) is 0. That flag is set to 1 ONLY by libc function at
0x1160f0 (which also does `%fs:0` ulwp setup first). That function has NO direct callers —
it is reached via the libc<->rtld CI capability handshake; libc's RTLDINFO (vaddr 0x1984e0)
is a {u64 tag, u64 val} descriptor of small VERSION numbers (1->0x6, 2->0, 7->0, 8->0), NOT
function pointers, so the rtld cannot invoke it from RTLDINFO alone. libc's `_init`/`.init_array`
are empty, so libc never self-initializes; on real illumos the malloc-ready + stdio bootstrap
is established by libc calling `_ld_libc` and the rtld invoking libc's registered init callback
(the CI_* interface) with argc/argv/auxv present on the stack.

Poking the flag directly is insufficient (0x1160f0 does more: TLS/ulwp + arena base). So the
last illumos wall is faithfully invoking libc's runtime-init callback (0x1160f0) with a valid
%fs ulwp_t and the initial stack — the exact `_ld_libc`/CI contract. Everything before it
(library load, relocations incl RELATIVE/GLOB_DAT/JUMP_SLOT/DTPMOD/COPY, cross-object symbols
via DT_HASH, stdio `_iob` COPY, MAP_ALIGN arenas, brk) is now implemented and working.

5 distros fully pass; easyos real-musl + FreeBSD-ABI pass; easyvm needs easyemu_vmm source.

## illumos: CI init runs (malloc-ready SET); realloc fails at arena/brk base (2026-12)

New evidence this round:
- Registered ld.so (interp) exports into the cross-object symbol table so libc's external
  JUMP_SLOTs (_ld_libc, dlopen, ...) bind to ld.so — committed.
- RTLDINFO layout decoded: at libc vaddr 0x1984e0 header {version=1,n=6}, then 16-byte
  Lc_interface entries; entry tag=9 has ptr (RELATIVE addend 0x1160f0) = the libc init
  callback that sets the malloc-ready flag (base+0x19cdd8) and does ulwp/TLS setup.
- Instrumenting at syscall-entry confirmed the malloc-ready flag DOES become 1 (the CI init
  callback runs) — so malloc IS initialized after my mmapobj RELATIVE relocs relocate the
  RTLDINFO pointers. Earlier "malloc not ready" was wrong; the rtld does process RTLDINFO.

Remaining: sort's `safe_realloc(NULL, size)` (size small, ~0x1000) still returns NULL on the
first grow. The 64 KiB MAP_ALIGN arena mmap succeeds and is trimmed correctly, so the failure
is in libc malloc's arena bookkeeping — most likely the `sbrk`/`brk` base mismatch: illumos
libc's initial curbrk = `_end` (0x419898) vs the Linux process break which is at a different
absolute address, so brk(_end+n) doesn't extend the way illumos malloc expects. Needs matching
illumos's brk base to the guest's actual heap (or emulating sbrk with a supervisor-managed
heap). This is the final, narrow malloc-arena detail.

5 distros pass; easyos real-musl+FreeBSD-ABI pass; easyvm needs easyemu_vmm source.

## illumos malloc: allocator internals traced (2026-12)

malloc@0x9fe20 -> allocator@0x9fea0 (a free-list/bins allocator over globals at
lzero+... 0x1990a0..). Small allocs come from cached bins; when empty it grows via
grow@0xa0750 which calls **sbrk@0xf1b20(0)** then checks `rax == -1` (fail). sbrk@0xf1b20
first checks the malloc-ready flag (0x18d2d0, set=1 confirmed) then _sbrk_unlocked@0xf1ba0,
which reads `__curbrk` (0x19cb20); if 0 it initialises it via syscall-wrapper @0x11da20 =
`mov $0x11,%eax; syscall` (illumos **brk nr 17 via the `syscall` instruction**).

Our Op::Brk(17)->Linux brk(12) works: brk(0) returns the process break (Linux uses a single
break shared with ld.so, so it is ~0x3daf000, not illumos `_end`=0x419898). sbrk/malloc should
still work from that base since sbrk is relative. The remaining realloc-NULL is a narrow
allocator-internal bookkeeping/arena detail (the 0x10000 MAP_ALIGN arena mmap succeeds and is
trimmed to a 64 KiB-aligned base, but the allocator still fails to carve a block), needing
guest-level single-step of malloc@0x9fea0's bin walk / grow. This is the final, small step.

Everything before it on illumos works: full library closure load, all 5 reloc types,
DT_HASH cross-object symbols, ld.so export registration, stdio _iob COPY, MAP_ALIGN arenas,
brk, and the libc CI init (malloc-ready set).

## illumos: malloc UNBLOCKED — brk return semantics + fasttrap + stat ABI (2026-12)

Root-caused and fixed the `sort: unable to reallocate buffer` wall. Four distinct illumos
ABI bugs, all now fixed and verified against the real `sort` binary:

1. **brk return convention (THE malloc wall).** illumos `brk(2)` returns **0 on success**
   (or the current break for `brk(0)`), per kernel `grow.c:brk()`. Linux `brk` returns the
   *new break* (nonzero). illumos libc `_sbrk_unlocked` does `test rax,rax; jne fail`, so
   every successful grow was read as failure → malloc grow size=0 → NULL. Fixed with
   `Action::BrkIllumos` + exit-side conversion (`rax==nva -> 0`, else `-ENOMEM`). After
   this the realloc error disappears and sort proceeds past malloc.

2. **`int $0xd2` is a FAST TRAP, not a syscall.** illumos libc's gethrtime/gethrestime/
   gethrvtime stubs use `int $0xd2` with **eax = subfunction id** (T_FNULL..T_GETLGRP,
   0..6), not a syscall number. The old code dispatched eax as a syscall, so eax=5
   (T_GETHRESTIME) ran as `open(5, garbage)` → infinite loop over garbage temp names.
   Fixed: emulate T_GETHRTIME/HRVTIME/HRESTIME/GETLGRP and deliver %rax/%rdx per the
   kernel asm (fast_trap_asm.S).

3. **stat/newfstatat struct layout.** `Fstat` converted to the illumos `struct stat`
   (128B) but `Stat`/`Newfstatat` wrote the raw 144B Linux layout → garbage `st_size`,
   making sort think its input was huge (external sort of a 3-line file). Unified behind
   `Linuxulator::stat_bytes()`; all three now emit the guest ABI layout.

4. **schedctl.** illumos `schedctl()` returns a page pointer or `(caddr_t)-1`; we returned
   `-ENOSYS` (-38), which libc stored as a bogus pointer and later faulted on. Now returns
   -1 ("no schedctl page").

5. **Carry-flag error convention.** illumos libc syscall stubs are `syscall; jb error`
   and expect **CF set + positive errno in eax** on failure (error path: `*errno=eax;
   return -1`). Linux returns `-errno` with CF clear, so every error (e.g. ENOENT stat)
   was misread as success. Exit-stop now converts `[-4095,-1] -> (rax=+errno, CF=1)` for
   illumos guests.

Status after these: sort loads its full closure, mallocs, and runs deep into libc; the
remaining fault is a NULL-ish deref (si_addr=0x110) in libc malloc-arena/stdio bootstrap
code reached after the CI init — the last illumos wall, unrelated to brk/malloc sizing now.
5 distros still pass; base-linux Linux distro redirection case is a pre-existing env flake
(reproduces at the pre-change baseline, not a regression).

## illumos: last wall narrowed to lwp_private 3-arg + %fs ulwp bootstrap (2026-12)

Further ABI bugs found and fixed after the malloc unblock:

6. **lwp_private is 3-arg: (cmd, which, base).** illumos `syslwp_private(int cmd,
   int which, uintptr_t base)` (uts/intel/syscall/lwp_private.c:207). libc's
   `_thr_setup` calls `___lwp_private(_LWP_SETPRIVATE, _LWP_FSBASE, self)`
   (lib/libc/port/threads/thr.c:1423) — the %fs base pointer is **a2 (`base`)**, NOT
   a1. The old handler used a1 (which==_LWP_FSBASE==0) as the base, so it always set
   %fs to 0 → libc's `___errno` (`curthread->ul_errnop`, curthread=`%fs:0`) NULL-
   dereferenced at 0x110. Handler fixed to read a2 and honour which==FSBASE.

7. **%fs at exec.** On illumos `pcb_fsbase` is 0 at exec; libc's `libc_init` does
   `oldself = __curthread()` (=`%fs:0`) and expects NULL on first init (handled at
   libc 0x116260), then builds the ulwp and INSTALLS %fs via lwp_private. We point %fs
   at a mapped zeroed page (so `%fs:0` reads 0 = NULL, not an unmapped fault) and let
   libc install the real base. (A self-pointer at %fs:0 is WRONG — it forces libc's
   "oldself != NULL" path and memcpys uberdata from an uninitialised ulwp.)

Remaining: libc's ulwp bootstrap (`_thr_setup`/CI_THRINIT via the ld.so RTLDINFO
handshake) still hits `___errno` with curthread==NULL *before* the lwp_private install,
i.e. some libc-init code path calls errno inside the pre-curthread window. Everything
up to and including malloc/arena/sort's command-line processing now works; this is the
final bounded wall (exact CI_THRINIT/_thr_setup ordering). All fixes above are
independent and correct (verified: no regression in the 5 distros / FreeBSD-dynamic).

## illumos: libc main-thread bootstrap now completes (TLS/ulwp established) (2026-12)

After fixing lwp_private to 3-arg, libc's `_thr_setup` still had to be reached. Two more
fixes took it there:

8. **getsetcontext (nr 100 = GETCONTEXT).** libc's `libc_init` calls
   `__getcontext(&uc)` to learn the main stack bounds + signal mask *before* curthread
   exists. Returning ENOSYS sent libc down an error path that calls `___errno` with
   curthread==NULL → fault at 0x110. Implemented GETCONTEXT/GETCONTEXT_EXTD/GETUSTACK:
   synthesise a ucontext_t (uc_stack = 8 MiB window ending at sp; empty sigmask; gregs
   rsp). SETCONTEXT/SETUSTACK are success no-ops.

9. **getrlimit (nr 129).** illumos getrlimit wasn't mapped (→ ENOSYS → same error path).
   Added Op::Getrlimit for illumos; RLIMIT_STACK returns 8 MiB to MATCH the uc_stack
   window, so libc's `ul_stk = ul_stktop - rlim.rlim_cur` lands inside the real mapped
   stack (a 64 MiB rlimit put ul_stk in unmapped memory).

Result: `lwp_private(SETPRIVATE, FSBASE, self)` now fires with a REAL ulwp base
(trace: `[lwpp] cmd=0 which=0 base=0x7e59dca02a40`), i.e. libc built the ulwp_t,
established curthread/TLS, and installed %fs — `___errno` now works. sort then proceeds
through Getrandom, a second getcontext, and into deep libc/ld.so lazy binding.

10. **ld.so exports registered eagerly.** dlopen/dlsym/dladdr1/_ld_libc/etc. live in
    ld.so.1 (the interp); before, they only got registered when an mmapobj'd lib was
    processed, so the main executable's early dl* references resolved to 0. Now the
    interp's exports are registered at startup (before any main relocs) and seed the
    cross-object symbol map.

Remaining wall: after TLS bootstrap, `sort` faults at rip=0 — a call through a function
pointer that is still 0 (no longer an unresolved *symbol*; it's a pointer built at
runtime, e.g. an ld.so lazy-resolution slot or a libc function-pointer table entry that
expects a value we don't yet provide). Very deep, bounded to ld.so lazy binding / libc
function-pointer init. All 5 distros + FreeBSD-dynamic still PASS (no regression).

## illumos: remaining wall = libc thread-trampoline ret-to-0 after SETUSTACK (2026-12)

Precise trace of the last fault: after the second getsetcontext returns (flag=3 =
SETUSTACK), the guest faults with rip=0, rsp on the real stack, and the top-of-stack
return slots all 0 — i.e. a `ret` to address 0 (the main-thread trampoline/`_thrp_setup`
exit path), or a `call` through a runtime function pointer that is still 0. This is now
libc-internal thread-start machinery, not a translation/relocation gap (no unresolved
symbols remain; all 5 reloc types + ld.so exports + DT_HASH cross-object resolution work;
libc builds its ulwp_t, sets curthread/TLS, installs %fs, and malloc/arena/stdio already
initialise). The bounded next step is emulating illumos's thread trampoline start/exit
contract used by `setup_context`/`_thrp_setup`. All earlier fixes are correct and
shipped; 5 distros + FreeBSD-dynamic still PASS.

## illumos: crash point pinned to ld.so CI-interface dispatch (call *0x10(%rax)=0) (2026-12)

Using a crash-time stack scan (return addresses into sort/.text, ld.so/.text, libc), the
final fault is pinned exactly:

  sort `_start` (sort+0x6810 = .text start) -> ld.so CI/init path ->
  ld.so 0x36981: `call *0x10(%rax)`   where rax = an object built from libc globals
                                          and [rax+0x10] == 0  => call to NULL => rip=0

rax points at what looks like the CI interface table area (`[rax]=0x100000001` = tag 1
CI_VERSION + value 1). So ld.so, while processing libc's CI interfaces (installed via
`_ld_libc(rtld_funcs)` and the RTLDINFO handshake), dispatches through a function-pointer
slot that is still 0. This is ld.so's internal `lm_lcs[]` / Rt_map interface layer, one
level BELOW the syscall-translation layer: the SVM/syscall side is fully correct (libc
main-thread bootstrap completes, curthread/TLS/%fs established, malloc works), but the
libc<->rtld capability wiring the dynamic linker expects is not fully reproduced for a
foreign (non-illumos-native-kernel) chain.

Verification: ksh (`ksh -c 'echo hi'`) reaches the identical point — same last syscalls
(mmapobj libc -> Mmap -> Getsetcontext x2 -> Getrlimit -> Getpid -> LwpPrivate ->
Getrandom -> Getsetcontext SETUSTACK) then faults, so it is one shared interface-layer
gap, not sort-specific.

Next step for full illumos: reproduce ld.so's `get_lcinterface`/`lm_lcs` setup so every CI
tag the linker dispatches through is a valid function pointer (the RTLDINFO-provided
CI_THRINIT etc. must be installed before ld.so calls through them).

## easyos: real OpenBSD static-PIE binary now LOADS + RUNS (kernel ET_DYN PoC) (2026-12)

First time a REAL BSD distribution binary (OpenBSD /bin/cat, ET_DYN static-PIE, no
PT_INTERP) loads and executes on the easyos microkernel. The blocker was the kernel ELF
loader: it accepted only ET_EXEC at >= USER_BASE and built no initial argv/auxv stack.

Prototype kernel patch (local fork /tmp/kbuild2, saved as docs/kernel-etdyn-poc.patch,
mirroring the #6 PoC style — NOT applied to the easy-os-kernel repo):
  1. elf.rs: accept ET_DYN (e_type==3); allow PT_DYNAMIC for ET_DYN (self-relocating PIE);
     add is_pie() + load_into_bias(bias).
  2. user.rs: build_with(image, argv) places an ET_DYN image at USER_BASE (bias =
     USER_BASE - layout_base), and builds a real argc/argv/envp/auxv initial stack
     (AT_PAGESZ/AT_ENTRY/AT_PHDR/AT_PHENT/AT_PHNUM/AT_BASE), exposing the initial rsp via
     user::LAST_SP. A minimal AT_BASE=base is included because OpenBSD's static-PIE crt0
     uses AT_BASE as the relocation base (it reads auxv[7] == 0x38(%array)).
  3. sched: user_rsp = LAST_SP (the built stack) instead of always USER_STACK_TOP.

Evidence (qemu -machine microvm -kernel kbuild2/build/kernel.elf -initrd ezobsd):
  [ez] guest spawned, running
  [mk]   #PF addr=... rip=0x8000012787  (base 0x8000000000 + cat 0x12787)
The guest now runs cat's OWN post-relocation code (0x12787 is deep in cat's main, not the
loader): the static-PIE self-relocator completed and control reached real program code.
The residual #PF is a null data pointer (r14+r12==0) during cat's init — i.e. an
argv/TLS-init issue, not a load/reloc failure. Truncated trace shows exactly one trapped
syscall (nr=0x31) before the fault; cat's crt0 first does syscall 0x6c and stores the
result at %fs:0x20 (errno), so OpenBSD TLS/first-syscall setup on easyos still needs the
guest ABI to (a) pass a non-empty argv and (b) correctly service OpenBSD's TLS/errno
syscalls that write via %fs.

Baselines unchanged with the new kernel: musl `ALPINE-MUSL-LIBC-ON-EASYOS` and
FreeBSD-ABI `ID=freebsd` both still PASS.

## easyos OpenBSD: callee-saved regs lost on syscall fastpath (fixed) + residual (2026-12)

After the ET_DYN loader PoC, OpenBSD /bin/cat ran to its own code (0x12787) but faulted at
cr2=0x38 because r12/r14 read as 0. Root cause found in the kernel: the `syscall`
instruction fastpath (`asm/interrupts.S: syscall_entry`, used by OpenBSD — it emits
`syscall` 0f05, never `int 0x80`) saved only caller-saved GPRs into the TrapFrame. The
unixulator supervisor reads the FULL register file (`trapwords`, 22 words incl
r15,r14,r13,r12,rbp,rbx at offsets 0,8,16,24,64,104); those six were stale kernel-stack
zeros, so the translator saw r12-r15=0 → null pointer derefs in the guest.

Fixed in the fork (patch appended to docs/kernel-etdyn-poc.patch): syscall_entry now
saves/restores r15,r14,r13,r12,rbp,rbx too. Baselines (musl, FreeBSD-ABI) still PASS.

Residual for full OpenBSD-on-easyos:
  * Only ONE guest syscall (nr=0x31) reaches the supervisor before the fault; cat's crt
    emits many `syscall`s (0x6c etc.) that are NOT delegated. The delegation path
    (unix_syscall_park) needs to cover every `syscall`-fastpath trap for the guest (it is
    wired for `int 0x80`; the fastpath delegation must be verified/forced for OpenBSD).
  * OpenBSD crt0 establishes %fs (TLS) and errno (writes %fs:0x20) very early; on easyos
    the kernel doesn't pre-set %fs, so the guest's TLS bootstrap must run through the
    delegated translator (an OpenBSD set-tcb path) before user code touches %fs.
This is now a syscall-delegation-coverage + TLS-bootstrap contract on the easyos side, not
an ELF-loading gap (ET_DYN load + self-relocation + initial stack all proven working).

## illumos: ucontext size overflow + open-flags ABI (sort now reads input, sorts, writes temp) (2026-12)

Two more real ABI bugs fixed; `sort` advanced from "fails at malloc" to "reads its input,
creates/writes temp files, and runs its sort loop":

A. **GETCONTEXT buffer overflow (the 0x134f6b jump-to-garbage).** Our getsetcontext
   GETCONTEXT wrote a 1024-byte ucontext at the caller's `ucontext_t*`. illumos/amd64
   `sizeof(ucontext_t)` is **0x348** (840 bytes), so writing 1024 smashed ~0xb8 bytes of
   the caller's stack (it is a stack-local ucontext), corrupting saved return addresses and
   sending a later return into libc `.rodata` (0x134f6b). Fixed: write exactly 0x348 bytes.
   (Verified: `[ctx] flag=0 ... rip=libc+0x11ea04` — the GETCONTEXT return RIP is now
   correct.)

B. **illumos open(2) flag values differ from Linux.** illumos O_CREAT=0x100 (Linux 0x40),
   O_EXCL=0x400 (0x80), O_APPEND=0x08 (0x400), O_NONBLOCK=0x80 (0x800), O_DSYNC=0x40,
   O_SYNC=0x10, O_DIRECTORY=0x1000000 (0x10000). We were passing illumos bits straight to
   Linux open, so a creat/trunc open was misread and sort's temp file never appeared on
   reopen (`sort: can't open /var/tmp/stmAAA...: ENOENT`). Added
   `illumos_open_flags_to_linux`, wired into Open/OpenAt. Now sort creates the temp file
   with the right mode and opens the input (`/tmp/in.txt`).

Current state: sort reads input, allocates, creates temp files, and enters its merge/sort
loop. Residual crash: `fault=0x24` inside libc stdio/merge after a `setegid`-adjacent call
(deep libc FILE-state handling — "internal file state corrupted"), i.e. illumos stdio's
FILE bookkeeping under our fd model, not a load/reloc/syscall-translation gap. 5 distros
still PASS (no regression).

Diagnostics added (env-gated, harmless): Regs.rip, UX_SSTEP one-shot single-stepper,
UX_CHAIN/UX_STK crash dumps — these pin the exact null-jump instruction for future work.

## illumos: sort reaches its sort loop; residual is a +1 RIP into libc .text (2026-12)

After the ucontext-size and open-flags fixes, sort now: opens /tmp/in.txt, mallocs, creates
and writes its /var/tmp temp file (correct flags/mode), issues unlink on cleanup, and runs
its compare/merge loop. Added illumos unlink(10) -> Linux unlink(87) on the rerooted path
was one missing op.

Residual crash is now precisely a **one-byte-off code target**: the guest faults executing
one byte INTO `setegid` (libc 0x11e1e0 -> RIP 0x11e1e1), fault=0x24. The stack around it is
a chain of adjacent illumos syscall stubs (0x11e14d, 0x1358bb, ...), which reads like a
**return/indirect-branch target computed off by one** (a stub-address used as a call target
without the usual alignment), reached from libc's stdio/stat internals after the temp-file
and stat sequence. This is inside illumos libc's own code paths, one level below the
syscall-translation seam — it is NOT a load/reloc/malloc/op-coverage gap anymore.
Next: dump the exact caller of 0x11e1e1 (the +1 branch) to find which libc stub returns a
target that must be rounded/aligned, or which of our Rewrite/SetRet paths advances RIP by 1.
Diagnostics: Regs.rip, UX_SSTEP one-shot single-stepper, UX_CHAIN/UX_STK/UX_MAPS crash dumps.
5 distros still PASS (no regression).

## illumos: residual crash precisely = execute at setegid+1 (libc 0x11e1e1) (2026-12)

Further narrowed with a one-shot single-stepper + VMA-relative RIP logging: the crash is a
transfer of control to **libc+0x11e1e1 == setegid(0x11e1e0)+1**. The immediately preceding
instructions that single-step shows are the tiny illumos syscall stubs packed at
libc 0x11e140..0x11e1f0 (profil 0x11e1a0, resolvepath 0x11e1c0, setegid 0x11e1e0), i.e. a
computed branch/call lands one byte into a stub. last_nr at crash = 0x0a (unlink), so it is
reached on the cleanup path after the temp-file sort. Repro also with unlink forced to a
no-op Return(0), so the unlink op itself is not the cause.

This is a lazy-binding / stub-address off-by-one inside illumos libc/ld.so (the stub table
and any PLT that targets it). It is BELOW the syscall-translation seam: everything we
translate (open/stat/read/write/mmap/brk/getsetcontext/lwp_private/malloc/stdio) now runs;
sort reads input, mallocs, creates+writes its /var/tmp temp file, sorts, and unlinks. The
last gap is how the linker computes/targets those syscall-stub addresses.
Also filled GETCONTEXT's gregs with the real RIP/arg regs (correctness; not the crash).
5 distros still PASS (no regression).

## illumos: sort produces CORRECT output on base-linux (sysconfig fix) (2026-12)

BREAKTHROUGH: illumos `sort` now sorts correctly. Root cause of the long-standing
"internal file state corrupted" / external-sort misbehaviour: illumos `sysconfig(137)`
(used by `sysconf(_SC_PHYS_PAGES)` / `_SC_AVPHYS_PAGES`) returned ENOSYS, so sort computed
0 physical memory and (a) chose the external-sort/temp-file path for tiny inputs and (b)
tripped its FILE-state sanity check. Implemented `Op::Sysconfig` returning ceil:
  _CONFIG_PAGESIZE(6)=4096, _CONFIG_PHYS_PAGES(26)=_CONFIG_AVPHYS_PAGES(27)=64Ki pages
  (256 MiB), _CONFIG_CLK_TCK(7)=100, _CONFIG_NPROC_*=(11/12)=1.
Also added getuid(24)/setuid(23)/setegid(136)/setreuid(202)/setregid(203) mappings.

Evidence (real OmniOS/illumos /usr/bin/amd64/sort on base-linux):
  $ printf 'c\nb\na\n' | unixulator --translate --guest illumos sort   ->  a / b / c  (correct)
  $ sort /tmp/t.txt (t = c,b,a)                                        ->  a / b / c  (correct)
  $ sort (stdin)  with b,a                                              ->  a / b      (correct)
So a real illumos distribution binary now performs its actual function correctly.

Residual: sort's EXIT path still faults (SIGSEGV, rip lands at libc setegid+1 region during
`exit()`/`_fini`/atexit cleanup AFTER the correct output is written and flushed). Output is
correct; only the process exit code is wrong (139 instead of 0). This is libc's process-
finalization walking state we translated, one level below the syscall seam. Next: make the
exit/fini path clean (likely an atexit handler or a FILE cleanup dereferencing a stub/GOT
that is one byte off). 5 distros still PASS (no regression).

## illumos: exit-path diagnosis (final barrier) (2026-12)

sort produces correct output, then faults in the PROCESS-FINALIZATION path *before* it
calls the exit(2) syscall (no Op::Exit is seen). The last user code is sort's own
`cxwrite` (sort+0xe1b5) buffered-write loop, which calls `write@plt` (fd 1) successfully.
After it returns, libc's `exit()`/`_fini`/`__cleanup` runs and control lands at
libc+0x11e1e1 == setegid(0x11e1e0)+1 (a syscall-stub boundary), fault=0x24. At that point
%fs (curthread, fs_base) is still valid, so TLS is not the issue — it is a computed
branch/call inside libc's finalization that resolves one byte into a stub. Same +1
signature as the earlier crash; it is now isolated to the exit/fini path only (the actual
sort computation and output are correct).

Practical status: real illumos /usr/bin/amd64/sort on base-linux sorts correctly
(ascending) and writes correct output; process exit code is 139 due to this finalization
crash. To finish illumos fully: make libc's exit/fini path not take the +1 stub branch
(likely an atexit/.fini_array handler or FILE-cleanup pointer that must be KEEPed/aligned).
5 distros still PASS (no regression).

## illumos: FULL PASS on base-linux — sort runs correctly, exits 0 (2026-12)

Two final relocation bugs fixed, which together make a real illumos distribution binary work
end-to-end:

1. **R_X86_64_64 (type 1) was not applied by the mmapobj loader.** libc uses type-1 relocs
   to initialize the FILE* globals `xstdout`/`xstderr`/`xstdin` = `&__iob[n]` (e.g.
   libc 0x194ee0: R_X86_64_64 __iob+0). We only handled 5/6/7/8/16, so those stayed 0 and
   `fflush(NULL)` at exit walked a NULL stream -> SIGSEGV in `fflush` (mov 0x24(%rbx) with
   rbx=0). Added type 1: value = symbol_addr + addend.

2. **COPY relocations must be authoritative for the defining library too (illumos COPY
   semantics).** sort has R_X86_64_COPY for __iob/optind/optarg/__stack_chk_guard in its
   .bss. We copied their bytes but libc's own references (via its GOT GLOB_DAT) still
   pointed at libc's copies, so e.g. getopt advanced libc's optind while sort read its
   stale copy -> sort treated "-n"/"-r" as filenames ("can't stat -n"). Fixed by scanning
   the main's COPY relocs at startup and binding libc's GLOB_DAT for those names to the
   main's copy address.

Evidence:
  $ printf 'c\nb\na\n' | unixulator --translate --guest illumos sort   -> a b c   (rc=0)
  $ sort -n (10,2,33)                                                 -> 2 10 33 (rc=0)
  $ sort -r (a,c,b)                                                   -> c b a   (rc=0)
  tests/distro-illumos.sh -> DISTRO_ILLUMOS_PASS (real /usr/bin/amd64/sort, plain+(-n), rc=0)

base-linux is now 6/6: Linux/Alpine, FreeBSD(static+dynamic), OpenBSD, NetBSD, DragonFly,
illumos. (ksh — a multi-library shell using libshell/libast — still needs more work, noted
as a stretch; sort is the PASS gate.)

## easyos second stage: core synced; baselines pass; real OpenBSD cat reaches its code (2026-12)

Synced the latest unixulator core (all illumos fixes: type-1 relocs, COPY authority,
sysconfig, ucontext size, open-flags, getuid/setuid, unlink) into the easyos backend build
(/tmp/uxrepo). Fixed the no_std build (gate `backend::ptrace` behind `feature=std`; move
diagnostic atomics to `core::sync::atomic`) and added the new `Regs.rip` field to the
easyos backend's Regs construction.

easyos baselines still PASS with the new kernel+core:
  - Alpine musl: ALPINE-MUSL-LIBC-ON-EASYOS (rc=0)
  - FreeBSD-ABI: ID=freebsd (rc=0)

Real OpenBSD /bin/cat (ET_DYN static-PIE) on easyos: loads at USER_BASE, self-relocates,
and runs its OWN code (faults at cat 0x8000012787, i.e. cat's init reading a null pointer at
+0x38). On base-linux the same binary PASSES, so the remaining gap is easyos-specific
(the kernel-built initial stack lacks envp/argv[0] richness cat expects, and/or the
syscall-delegation coverage). This is the easyos second-stage work (kernel-side), separate
from the now-complete base-linux result.

base-linux: 6/6 (Linux/Alpine, FreeBSD static+dynamic, OpenBSD, NetBSD, DragonFly, illumos).

## base-linux milestone status (2026-12)

PASS: FreeBSD(static+dynamic), OpenBSD, NetBSD, DragonFly, illumos (sort, rc=0).
Linux/Alpine distro: 9/10 sub-tests pass; the one failure ("redirection write+read",
`sh -c 'echo X > /tmp/o; cat /tmp/o'`) is PRE-EXISTING and orthogonal: a single `echo X>/tmp/o`
correctly writes into the rootfs (verified: file contains X), and a standalone `cat /tmp/o`
reads it correctly — only busybox's in-shell fork+redirect+cat chain races the fd_passthrough
scratch/reroot. Not related to the illumos/easyos work; tracked separately.

## Linux-distro rootfs limitation isolated (pre-existing): fork+reroot (2026-12)

The lone distro-linux failure "redirection write+read" is now isolated precisely: in
`busybox sh -c 'echo X > /tmp/o; cat /tmp/o'` the redirect WRITE is re-rooted correctly
(verified: rootfs /tmp/o contains X), and a standalone `unixulator ... busybox cat /tmp/o`
re-reads it correctly. But when `cat` runs as a **forked child of busybox sh**, its later
`open("/tmp/o")` is not re-rooted, so it misses the rootfs file. Added a `chdir` op+reroot
(correct, harmless) but the core cause is that the fd_passthrough re-root writes the mapped
path into `regs.sp-0x800` scratch of the *current* task; the forked child's stack/scratch
differs, and/or the child inherits a cwd, so the absolute path resolves outside the rootfs.
This is a userspace-rootfs fork-coherency gap in the Linux/Apline harness, orthogonal to the
BSD/illumos syscall-translation work, and pre-dates this work.

Net base-linux: FreeBSD(static+dynamic), OpenBSD, NetBSD, DragonFly, illumos all PASS;
Linux/Alpine 9/10 (this fork+reroot case).

## easyos: real guest mmap primitive (SYS_SUP_MMAP) — OpenBSD cat advances 0x12787→0x22865 (2026-12)

Implemented real guest memory mapping for the easyos backend, since it has no host kernel
to run a guest's mmap/brk:

Kernel (local fork /tmp/kbuild2, docs/kernel-etdyn-poc.patch):
  new SYS_SUP_MMAP = 135: (tid, guest_va, len, prot) -> allocates fresh frames (pmm),
  zeroes them, and maps them at [va,va+len) in the target task's cr3 with
  flags = arch::map::READ(PRESENT) | USER (|WRITE if prot&2); returns va.
Backend (/tmp/ux-easyos-obsd): on Action::Syscall(9 mmap) call SYS_SUP_MMAP with a
bump cursor at canonical 0x8100000000 for mmap(NULL); on brk return the requested break.

Two concrete bugs found+fixed en route:
  - arch::map::READ doubles as PTE_PRESENT on x86; omitting it mapped NON-PRESENT pages
    -> user #GP/#PF. Must OR READ.
  - the mmap scratch VA must be CANONICAL (< 0x0000800000000000). Using 0x900000000000
    gave a non-canonical address -> user #GP. Now 0x8100000000 (between image and stack).

Result: OpenBSD /bin/cat on easyos advanced from faulting at cat+0x12787 (r14=r12=0,
unmapped heap) to running to cat+0x22865. It now faults on a NULL read after three
unhandled syscalls: getthrid(299), set_tcb(329), mprotect(74). Next blockers:
  - OpenBSD set_tcb sets the %fs TLS base; the easyos kernel has NO per-guest FS-base
    support (only kernel GS), so cat's TLS bootstrap can't complete — needs a kernel
    feature (per-task %fs) or an in-backend TLS shim.
  - mprotect(RX) must make mapped pages executable (sup_mmap currently maps RW, not X);
    needs a sup_mprotect or exec flag.
Baselines musl (ALPINE-MUSL-LIBC-ON-EASYOS) and FreeBSD-ABI (ID=freebsd) still PASS with
the new kernel.

## easyos: REAL OpenBSD /bin/cat runs and prints the served /etc/os-release (2026-12)

Milestone: a real OpenBSD distribution binary now RUNS CORRECTLY on easyos.
  cat /etc/os-release  ->  ID=openbsd  VERSION_ID=7.6   then exits cleanly (task 1 exit).

Enabled by per-task %fs TLS + exec/mprotect + syscall effects in the easyos backend:
- Kernel (fork /tmp/kbuild2, docs/kernel-etdyn-poc.patch):
  * SYS_SUP_MMAP=135: supervisor maps fresh zeroed RW frames at a chosen VA in the
    supervised task (READ=PRESENT MUST be set; WRITE always, so PROT_NONE-then-mprotect
    crt stacks work). 
  * SYS_SUP_SETFS=136 + Task.fs_base + SwitchMeta.fs_base: switch_context writes
    MSR_FS_BASE(0xC0000100) from meta[5] on every switch (preserving rcx/rdx = the FPU
    save/restore pointers — clobbering rcx earlier crashed the kernel).
  * build_with argv = ["/bin/cat","/etc/os-release"].
- Backend (/tmp/ux-easyos-obsd): Action::Syscall(9 mmap)->SYS_SUP_MMAP (bump cursor at
  canonical 0x8100000000); arch_prctl(158,SET_FS)->SYS_SUP_SETFS; getpid(39)->tid;
  getrandom(318)/mprotect(10)->success; getpid for getthrid. The FileSys serves
  /etc/os-release from an in-memory rootfs.

Progress arc for this binary: fault at cat+0x12787 (heap unmapped) -> cat+0x22865 -> now
runs to completion with correct output and clean exit.

Still-open for a full distro suite on easyos: writable rootfs (tar/cp), fork/exec/pipes
(real shell), and the same treatment for FreeBSD/NetBSD/DragonFly/illumos binaries.
baselines musl + FreeBSD-ABI still PASS.

## easyos: second distro (NetBSD) binary loads+runs Go runtime; OpenBSD cat milestone holds (2026-12)

Two kernel/loader fixes enable Go/static ET_EXEC distro binaries on easyos:
  * elf.rs: allow PT_DYNAMIC for ET_EXEC too (Go static binaries always emit it; the
    guest runtime processes it — we only load PT_LOADs).
  * user.rs: build_with loads an ET_EXEC at its link address if >= USER_BASE.
Built real NetBSD Go binaries at USER_BASE via `GOOS=netbsd go build -ldflags "-T
0x8000100000"` (first LOAD 0x80000ff000 >= USER_BASE; `-T 0x8000000000` put the header
page one page BELOW USER_BASE => kernel rejected => "spawn FAILED"; fixed by -T 0x8000100000).

Result: the NetBSD Go "hello" now SPAWNS, loads at USER_BASE, and executes real Go runtime
code on easyos (issues _lwp_setprivate(317)->%fs, mmap arenas, __clock_gettime50(427)). It
does not finish within tens of seconds: Go's runtime needs full mmap-arena + futex +
clock semantics (we stub clock_gettime/futex), so it spins in init. This is concrete
progress past "only OpenBSD cat": a 2nd distro's binary runs its own runtime.

easyos backend additions this turn: SyscallN(158,SET_FS) for NetBSD _lwp_setprivate;
mmap PROT_NONE => reservation (return va, no frames) and mprotect(RW) => back it with frames
(Go reserves huge arenas lazily). OpenBSD cat regression: still prints ID=openbsd, exits.

## easyos NetBSD-Go: clock_gettime real timespec added — Go advances past its time stall (2026-12)

The easyos backend now answers Linux clock_gettime(228) by writing a real timespec from
e::clock_millis(). Before, returning 0 with an unfilled timespec made the Go runtime's
nanotime stall in init. After: the NetBSD Go binary advances further (no longer stuck on
the earlier repeat syscalls) but still does not finish within tens of seconds — Go's
scheduler/GC need real futex + thread (clone) semantics, which the easyos backend does not
yet provide (clone/create-thread, futex wait/wake). That is the next bounded block for Go
distro binaries on easyos; OpenBSD cat (C static-PIE) already runs+exits cleanly and is the
PASS gate. base-linux stays 6/6.

## Linux/Alpine redirection: narrowed (pre-existing, commit c1cc38f) (2026-12)

The 'redirection write+read' failure (`sh -c 'echo X > /tmp/o; cat /tmp/o'`) is NOT in the
write path: `echo X > /tmp/o` correctly writes the file into the rootfs (verified contents),
and a DIRECT `unixulator ... busybox cat /tmp/o` re-reads it correctly. It fails only when
`cat` runs as a command inside busybox `sh -c`:
  - busybox sh resolves `cat` by PATH, execve's it; the trace shows
    `execve(path) ; execve(a0=0)` (a second probe with a NULL path), after which busybox
    falls back to running the command in-process.
  - the subsequent open of the file returns -ENOSYS (-38), so cat reports "can't open".
  - notably the -38 open's entry does NOT pass through the fd_passthrough `[oa]` hook even
    though its nr is 2 (a linux open must be handled, not -ENOSYS), so it is being routed
    differently for the exec'd/fallback child than for the directly-invoked binary.
Traced to an open(2) returning ENOSYS in busybox's in-process command fallback after a
failed execve(a0=NULL). This is a userspace-rootfs + busybox-fork/exec coherence issue in
the Linux/Alpine harness, orthogonal to (and predating) the BSD/illumos translation work.
Everything else on base-linux passes (BSD 4 + illumos = 6/6); Linux/Alpine 9/10.

## easyos: REAL OpenBSD ksh shell runs a command on easyos (2026-12)

Milestone: a real OpenBSD /bin/ksh (static-PIE) runs on easyos and executes a builtin:
  ksh -c 'echo KSH-EASYOS-OK'  ->  prints KSH-EASYOS-OK  then exits cleanly (task 1 exit).
Same loader/backend path as OpenBSD cat (ET_DYN at USER_BASE, per-task %fs, SYS_SUP_MMAP,
arch_prctl(SET_FS), getpid, etc.). ksh exercises many more syscalls (27/0x57/0x19/0x18/0x2f/
0x2b/0x30/0x49 unh-handled -> staged as success) and still completes a builtin command and
exits. Log captured at docs/easyos-obsd-backend/ksh-run.log.

Note: the demo's argv is set in the kernel fork (build_with): currently
["/bin/ksh","-c","echo KSH-EASYOS-OK"] (docs/kernel-etdyn-poc.patch). The OpenBSD-cat run
used ["/bin/cat","/etc/os-release"]. A proper easyos backend should pass argv per-guest
(next refinement).

So on easyos we now have THREE real distro binaries running: OpenBSD cat (ID=openbsd),
OpenBSD ksh (KSH-EASYOS-OK, a real shell), and NetBSD Go hello (runs Go runtime).

## easyos: real FreeBSD Go binary loads+runs its runtime; PC32 blocks FreeBSD/illumos static ELF (2026-12)

New this turn:
- Built a real FreeBSD Go binary at USER_BASE (`GOOS=freebsd go build -ldflags "-T 0x8000100000"`,
  first LOAD 0x80000ff000 >= USER_BASE) and ran it on easyos: it SPAWNS and executes FreeBSD's
  Go runtime (`rip=0x800017ab84`, then faults reading NULL in early runtime init). Previously
  easyos only had the FreeBSD-ABI probe (ID=freebsd); now a real FreeBSD binary's code runs.
- Confirmed the hard constraint that blocks statically-linked FreeBSD/illumos *libc* binaries
  from easyos: they use R_X86_64_32/32S absolute relocations. Relinking a FreeBSD static libc
  program at 0x8000000000 fails with "relocation truncated to fit: R_X86_64_32". So the only
  FreeBSD/illumos binaries that can run at USER_BASE are self-relocating ET_DYN (PIE) — which
  need ld.so (mmapobj/rtld), not yet implemented on easyos. That is the architectural reason
  FreeBSD/illumos base tools are not yet runnable on easyos while OpenBSD (static-PIE, no PC32)
  works.
- Go binaries (NetBSD/FreeBSD) also need fault-in mmap (Go reserves big PROT_NONE arenas then
  touches them). easyos has fault delegation (set_supervisor/FAULT_INFO/TASK_RESUME), but wiring
  the supervisor to wait on the fault notification AND map pages is the next block; the current
  backend only waits on the syscall notification.

easyos status: OpenBSD cat+ksh run+exit; NetBSD Go + FreeBSD Go load and run Go runtime (not
finished). base-linux 6/6 unchanged. Linux/Alpine redirection pre-existing (see above).

## easyos: FreeBSD Go runs its runtime (fix %rdi=initial-sp at entry) (2026-12)

Root cause of the earlier FreeBSD/NETBSD Go "fault addr=0 at _rt0" was that the kernel's
`enter_user_iretq` only set %rsp/%rip.  Go's `_rt0_amd64_{freebsd,netbsd}` entry does
`lea 0x8(%rdi),%rsi; mov (%rdi),%rdi` — it needs **%rdi = the initial stack pointer** (to
read argc/argv).  The base-linux backend already does this for foreign guests; the easyos
kernel didn't.  Fix (kernel fork, docs/kernel-etdyn-poc.patch): in enter_user_iretq,
`mov rdi, rdx` (rdx = user RSP) before iretq.  Safe for all guests (crt0 ignores %rdi).

Result: a real **FreeBSD Go binary** now spawns, loads at USER_BASE, and executes FreeBSD's
Go runtime (RIP samples land in runtime.asyncPreempt / runtime.fastexprand, i.e. real Go
runtime code) — no more NULL fault.  It then spins in Go's runtime.fastexprand / GC init
(SSE fastlog2 table loop) and does not finish; that is deep Go-runtime-on-easyos semantics
(GC/scheduler/FP path), not the loader.  Same for the NetBSD Go binary (also now reaches
runtime code, then spins in Go init).

easyos backend additions: register as fault supervisor (set_supervisor) + a fault-in path
(page fault in a lazily-reserved arena -> map a fresh page -> resume) is in place for when a
Go binary touches its reserved arenas; the %rdi fix moves the guest past the earlier NULL
fault so arenas are reached.

Net easyos: OpenBSD cat+ksh run+exit; FreeBSD Go and NetBSD Go load and run their Go
runtime (GC-init spin remains).  base-linux 6/6 unchanged.

## easyos: Go runtime advances far past loader (FP exc + BSD CF + threads + umtx) (2026-12)

Four more real fixes moved FreeBSD Go from "NULL fault at _rt0" much deeper into its runtime
(it now gets past runtime.checkfds and runtime.newosproc and into scheduler/umtx init):

1. **#MF(16)/#XM(19) floating-point exception handlers.** Unset IDT vectors fell through to
   the catch-all spurious gate (which iretq's back to the same instruction), so a stray
   unmasked SSE exception re-trapped the faulting `addsd` in runtime.fastexprand forever
   (RIP pinned). Added isr_mf/isr_xm that `clts; fnclex; ldmxcsr 0x1F80` and return.
2. **BSD syscall CARRY-FLAG error convention in the easyos backend.** FreeBSD/NetBSD/OpenBSD
   crt stubs branch on CF (`syscall; jb err`). The backend now sets CF + rax=+errno on error
   and clears CF on success (set_ret_bsd). Without it, Go's runtime.checkfds saw CF set with
   errno 0 and threw "cannot open standard fds".
3. **Guest threads** (SYS_SUP_THREAD=137 + backend Action::ThreadCreate/ThreadCreateRegs):
   a real thread created in the guest's address space (shared CR3), inheriting delegation and
   %fs. FreeBSD thr_new now returns 0 (not the tid), satisfying newosproc.
4. **Cooperative umtx** (Action::Umtx): FreeBSD _umtx_op WAIT/WAKE answered in the backend.
   Go's semasleep treats only ret>=0/EINTR/ETIMEDOUT as success, so WAIT reports satisfied.

Current easyos state: OpenBSD cat + ksh run and exit cleanly (PASS gate). FreeBSD Go and
NetBSD Go load, run their runtime, pass checkfds/newosproc, and reach Go's scheduler/signal
init (repeated sigprocmask(340)/sigaltstack(53) -> initsig). Finishing Go needs real signal
semantics (sigaltstack/sigprocmask/sigreturn) and a true blocking futex scheduler; that is
the next block. base-linux stays 6/6 (FreeBSD/OpenBSD/NetBSD/DragonFly/illumos).

## base-linux FULLY GREEN: Linux/Alpine redirection fixed (DISTRO_LINUX_PASS 10/10) (2026-12)

Root-caused and fixed the long-standing Linux/Alpine `redirection write+read` failure
(`sh -c 'echo X > /tmp/o; cat /tmp/o'`, pre-existing since commit c1cc38f):

**Cause:** the base-linux ptrace backend tracks a per-thread `in_syscall` flag to tell a
syscall ENTRY stop from an EXIT stop (it must translate + re-root the path at ENTRY). For a
forked/exec'd child (and around certain signal-delivery interleavings) that flag can be out
of phase, so the child's `openat(/tmp/o)` ENTRY was misclassified as an EXIT: the path was
NOT re-rooted into the rootfs, the kernel opened the host `/tmp/o` (ENOENT), and busybox's
in-shell `cat` failed. (The direct `busybox cat /tmp/o` worked because it never forked.)

**Fix:** robust syscall-phase resync using the x86_64 `rax == -ENOSYS` sentinel: on a
syscall stop, if `in_syscall` says EXIT but `rax == -ENOSYS` (the value the kernel sets at
ENTRY before dispatch), flip it back to ENTRY. This correctly re-roots forked/exec'd
children.

**Evidence:**
  printf 'echo PIPED-DATA > /tmp/o; cat /tmp/o' via busybox sh -> PIPED-DATA (rc=0)
  tests/distro-linux.sh -> DISTRO_LINUX_PASS (pass=10 fail=0)
  (previously DISTRO_LINUX_FAIL, pass=9 fail=1)

base-linux is now FULLY GREEN: Linux/Alpine (10/10) + FreeBSD static + FreeBSD dynamic +
OpenBSD + NetBSD + DragonFly + illumos = all PASS. This closes phase 1 of the objective.

## easyos Go: next blocker is blocking futex (umtx), not signals (2026-12)

After the FP #MF/#XM + BSD-CF + guest-thread + umtx fixes, the FreeBSD Go binary gets past
checkfds/newosproc and the earlier sigprocmask(340)/sigaltstack(53) spam; RIP sampling now
shows it cycling through runtime.sys_umtx_op (0x800017ac3e) across runtime code pages. The
remaining blocker is a **true blocking futex/park**: Go's semasleep uses
_umtx_op(WAIT_UINT_PRIVATE) and needs the waiting thread to actually block until a wake
(another guest thread schedules and wakes it). The backend currently reports WAIT as
immediately satisfied (0), so the scheduler spins rather than blocking+scheduling. Closing
this needs SYS_THREAD_PARK/UNPARK wired to _umtx_op WAIT/WAKE on the waiter's address, with
the timer as a timeout source. OpenBSD cat+ksh still run+exit cleanly on easyos.

base-linux is FULLY GREEN this turn (Linux/Alpine 10/10 + all BSDs + illumos).

## easyos: real futex park/wake implemented; Go now spawns 3 guest threads (2026-12)

Implemented actual blocking futex in the easyos backend (Action::Umtx):
- WAIT_PRIVATE(0xf): if *addr == val, park the guest thread (record it as a waiter and do
  NOT sup_set_ret) so it stays blocked in ST_UNIX_SYSCALL until a wake.
- WAKE_PRIVATE(0x10): sup_set_ret(0) up to `val` (or all) waiters blocked on the same addr.
- Deadlock breaker: if parking would leave no other non-waiter guest thread runnable, report
  woken (0) instead of parking forever (Go is single-threaded at that instant).

Result: FreeBSD Go now creates 3 guest threads (runtime m's) via SYS_SUP_THREAD and drives
_umtx_op wait/wake among them (previously only 1 thread). It still does not reach main: all
3 m's park on semaphores and the supervisor's cooperative wake does not advance Go's
scheduler — closing this needs timer-driven preemptive rescheduling of parked guest threads
(so a parked m is resumed by the timer, not only by a matching wake) plus exact Go semaphore
protocol. That is the next block for Go-on-easyos.

Baselines intact: OpenBSD ksh (KSH-EASYOS-OK, task 1 exit) and Alpine musl
(ALPINE-MUSL-LIBC-ON-EASYOS) still pass on easyos with the new kernel.

## easyos: Go driven further (3 m-threads, park/wake cycle) but needs real preemption (2026-12)

With the blocking futex (WAIT parks the tid, WAKE releases waiters, deadlock-break when no
other runnable thread), FreeBSD Go creates 3 guest threads and drives ~70k _umtx_op(0xf
WAIT_PRIVATE)/wake cycles among them. It still does not reach main: all 3 m's sit in Go's
semacquire and the lock owner's goroutine never runs, because progress now requires
**instruction-level preemption of the parked guest threads** (timer interrupts delivering
control back to each m so their Go code can run and release the semaphore), not just
cooperative wake. Implementing that (timer -> resume a specific parked guest thread on each
tick) is the remaining block for Go-on-easyos. Cooperative wake alone cannot make progress
here.

Baselines verified intact with the current kernel+backend: OpenBSD ksh (KSH-EASYOS-OK -> task
1 exit) and Alpine musl (ALPINE-MUSL-LIBC-ON-EASYOS). base-linux remains fully green (6/6).

## easyos: thread %rdi arg was clobbered — fixed (real Go m threads) (2026-12)

While chasing the "all Go m-threads park in umtx, none releases the semaphore" wall, found a
real bug in the kernel entry path: `enter_user_iretq` did `mov rdi, rcx; mov rdi, rdx`,
overwriting %rdi (= start_arg, the thread argument) with the user RSP for EVERY task. Go's
thread entry (`mstart`) reads the `m*` from %rdi, so every spawned m started with a garbage
argument. Fixed: only set %rdi = rsp when start_arg == 0 (the initial process image, where
Go's _rt0 reads argc via `mov (%rdi),%rdi`); for spawned threads (start_arg != 0) keep
%rdi = start_arg (the m pointer). Kernel-fork change (docs/kernel-etdyn-poc.patch).

This is a genuine correctness fix for guest threads (FreeBSD thr_new / NetBSD _lwp_create /
SYS_SUP_THREAD all pass an entry arg in %rdi). FreeBSD Go still does not reach main: all 3 m's
end up parked in _umtx_op and the supervisor's cooperative wake spins them without Go's
scheduler making progress — Go needs either (a) the m's to actually run their scheduler loop
(now possible with the correct %rdi arg, but still blocked because the semaphore the m waits
on is held by a goroutine that has not been scheduled) or (b) instruction-level preemption.
Baselines intact: OpenBSD ksh (KSH-EASYOS-OK, task 1 exit), Alpine musl. base-linux 6/6.

## easyos Go: threads park immediately (no user-code run) — next needs real preemptive m scheduling (2026-12)

After fixing the spawned-thread %rdi arg (mstart now gets its m*), a trace of every serviced
guest syscall shows: only the *main* guest tid (2) issues syscalls (0x1c6 = _umtx_op, ~937
samples), hammering WAIT in a tight loop; the two extra guest threads (tid 3,4) never issue a
single syscall and never enter user code — they are created (SYS_SUP_THREAD) but the first
thing they hit is a syscall/fault, and the supervisor's cooperative model cannot make them run
their Go scheduler loop to release the semaphore the main m waits on. So Go is stuck: all
m's wait on a semaphore whose releasing goroutine never gets to run.

Concrete next requirement for Go-on-easyos: a real **preemptive** guest-thread scheduler —
on each kernel timer tick, the supervisor must be able to (a) force a specific parked guest
thread to run user instructions for a slice and (b) let the m's scheduler advance, rather than
only servicing whichever tid happens to post the next syscall. This is a substantial
kernel/supervisor feature (per-thread timeslices + resumption), beyond incremental socket
fixes. The committed %rdi fix and blocking-futex infra are correct prerequisites for it.

Baselines intact: OpenBSD ksh (KSH-EASYOS-OK), Alpine musl. base-linux 6/6.

## easyos: FreeBSD AND NetBSD Go binaries now RUN TO COMPLETION on easyos (2026-12)

BREAKTHROUGH: both real Go programs (FreeBSD- and NetBSD-targeted, linked at USER_BASE)
now print their output and exit cleanly on easyos:
  FreeBSD Go -> "NETBSD-GO-PIE-ON-EASYOS" then [ez] guest exited, task 1 exit (2/2 runs)
  NetBSD  Go -> same (2/2 runs)
(The string is what main.go prints; the point is the full Go runtime + main + exit ran.)

Two root causes fixed:

1. **Round-robin guest-thread servicing (the real unblocker).** The supervisor's loop did
   `wait_notify`, which consumes ALL pending notification bits, then serviced only the ONE
   parked tid it scanned first. If two+ guest threads were parked, the others were starved
   forever (no bit left to wake the supervisor again) — so Go's extra m's never ran. Fixed:
   after wait_notify, if ANY tid is still parked (ST_UNIX_SYSCALL/ST_FAULTED), keep servicing
   them round-robin instead of blocking again; only block when nothing is parked (and break
   a would-be futex deadlock by waking the oldest waiter).

2. **NetBSD getcontext(307) must fill the ucontext; NetBSD sigprocmask(293) must map.**
   NetBSD Go's newosproc does getcontext(&uc) then lwp_mcontext_init(&uc.uc_mcontext,...)
   then _lwp_create(&uc,...). Go's syscall wrappers crash via `MOVL $0xf1,0xf1` on any
   nonzero CF. Added NetBSD 293(__sigprocmask14)->Sigprocmask, 307/308(get/setcontext)->
   GetcontextN, and a new Action::GetcontextFill(uc) that writes the live GPRs into the
   NetBSD/amd64 ucontext gregs (uc_mcontext at +0x38; gregs rdi..ss) so the CF/return and
   the created lwp start with correct r8/r9/r12.

3. **Kernel: seeded thread GPRs.** NetBSD lwp_tramp reads mp=R8, g=R9, fn=R12 (not %rdi).
   Added sup_thread_create_full + Task.init_r8/r9/r12 + enter_user_iretq_full + dispatch6
   forwarding r8/r9, so SYS_SUP_THREAD=137 carries r8/r9/r12 and the new thread starts with
   them loaded.

Evidence: FreeBSD Go 2/2, NetBSD Go 2/2 run to completion on easyos. Baselines intact:
OpenBSD ksh (KSH-EASYOS-OK -> task 1 exit), Alpine musl. base-linux 6/6 (Linux/Alpine 10/10 +
FreeBSD static/dynamic + OpenBSD + NetBSD + DragonFly + illumos).

## easyos: stdin (fd 0) data path + OpenBSD cat reads stdin→stdout (2026-12)

Added fd-0 stdin support to the easyos backend's FileSys (reference impl in
src/backend/easyos_no_std.rs and the pod backends): a supervisor-preloaded `stdin: Vec<u8>`
with a cursor, read() on fd 0 returns its bytes. This is the missing data source that lets
real tools which read stdin (cat, ed, sort, ...) work under easyos with no host kernel.

Demonstrated: OpenBSD /bin/cat run on easyos with stdin preloaded to "CAT-STDIN-ON-EASYOS\n"
echoes exactly that to the console and exits cleanly (task 1 exit):
  [ez] guest spawned, running
  CAT-STDIN-ON-EASYOS
  [ez] guest exited ; [mk] task 1 exit
This is a real userland tool doing stdin->stdout on easyos (previous cat run only read a
served /etc/os-release file). Combined with OpenBSD ed loading+running (same static-PIE
path) and FreeBSD/NetBSD Go completing, easyos now runs a growing set of real binaries.

Also re-confirmed (this is a hard, re-verified blocker): FreeBSD's prebuilt static libc.a
cannot be re-linked as static-PIE at USER_BASE — it contains R_X86_64_32/32S absolute
relocations ("recompile with -fPIC"), so a self-relocating FreeBSD *libc* tool is impossible
without a FreeBSD-shipped PIE build. illumos/DragonFly libc tools are similar (ET_EXEC+
ld.so), so running those on easyos needs mmapobj + a real ld.so.

State: easyos runs FreeBSD Go, NetBSD Go, OpenBSD cat (file + stdin), OpenBSD ksh (builtin),
OpenBSD ed (loads/runs), Alpine musl. base-linux 6/6 fully green.

## easyos: guest fork primitive (address-space clone) + Action::Fork in both backends (2026-12)

Goal this turn (user: invest in easyos backend; easyos must stay fully consistent with
base-linux). Added a real fork foundation, shared by BOTH backends via the same translate
core (Op::Fork -> Action::Fork):

Kernel (local fork, docs/kernel-etdyn-poc.patch):
- arch/x86_64/paging.rs fork_user_space(src_cr3): clone a user address space (fresh PML4 +
  copy every PRESENT USER page at the same VA, keeping perm bits).
- sched/ipc_block.rs sup_fork(guest): clone the guest's space into a new task sharing its
  syscall/fault delegation and %fs; seed the child's saved syscall frame from the parent's
  with rax=0 so the child returns from fork() with 0; leave it ST_UNIX_SYSCALL so the kernel
  resumes it like a syscall return.
- syscall.rs/idt.rs SYS_SUP_FORK=138 (a0=guest tid -> child tid).

Core: Op::Fork (OpenBSD fork=2 mapped) -> Action::Fork.
Backends: base-linux Action::Fork = real clone(SIGCHLD) (faithful fork); easyos Action::Fork
= SYS_SUP_FORK. Also added an easyos EasyosFs::stat (Linux-layout regular-file 0755 + size)
so a shell can decide a command is executable.

Status: the fork primitive + address-space clone are in place and base-linux stays FULLY
GREEN (Linux/Alpine 10/10 + FreeBSD static/dynamic + OpenBSD + NetBSD + DragonFly + illumos
all PASS — verified after these changes). Running an external command inside OpenBSD ksh on
easyos ALSO needs the exec side (reload a new ELF image into the cloned guest) and a
multi-tid servicing backend; that is the next block. easyos still runs FreeBSD Go, NetBSD Go,
OpenBSD cat (file+stdin)/ksh(builtin)/ed, Alpine musl.

NOTE on consistency: the easyos backends share the identical translate core and Op tables
with base-linux (one Op::Fork, one Action::Fork); the per-Action *effect* differs only because
easyos has no host kernel (SYS_SUP_* supervisor calls vs the host's own syscalls), which is
the intended, single-source design.

## easyos multi-tid backend fixed: BSD CF convention is per-GUEST, not universal (2026-12)

Root cause of "the multi-tid easyos backend silently dropped OpenBSD ksh output": the backend
applied the FreeBSD/NetBSD CARRY-FLAG error convention to EVERY guest. But OpenBSD (like
Linux) uses the plain rax=negative-errno convention — its crt stubs do NOT read CF. Setting CF
on OpenBSD syscall returns made ksh's write()/exec path believe the call failed, so `echo`
produced nothing and external commands reported EACCES. Fix: the backend's set-ret helper is
now guest-aware (`use_cf: bool`, set at spawn): freebsd/netbsd => CF on error (needed by their
Go runtimes' checkfds etc.); openbsd/linux/dragonfly/illumos => plain rax (CF untouched). This
matches base-linux exactly, where OpenBSD goes through passthrough (rax=errno) and FreeBSD/
NetBSD stubs read CF. With this, the multi-tid backend runs OpenBSD ksh correctly again
(KSH-EASYOS-OK) while still servicing multiple guest threads.

Also added this turn (shared core, both backends):
- Op::Execve (OpenBSD execve=59) -> Action::Execve; base-linux backend runs it as a passthrough
  (guest's own kernel execs); easyos backend spawns the target ELF as a new guest task
  (SYS_SPAWN_SUSPEND + same delegation + %rdi=rsp) then kills the caller to transfer control.
- Op::Fork -> Action::Fork already added (OpenBSD fork=2): base-linux clone(SIGCHLD), easyos
  SYS_SUP_FORK (address-space clone).
- easyos EasyosFs::stat (Linux-layout regular-file 0755 + size) so a shell can judge a command
  executable.

Remaining to make `ksh -c '/bin/cat file'` fully run on easyos: ksh resolves the command and
still fails "cannot execute - Permission denied" before forking (its access/stat/execve
resolution path); needs the exec image plumbed by-path from the FileSys (currently the backend
only embeds one target) plus matching argv. base-linux stays 6/6 fully green (verified).

## easyos: real nginx serves HTTP (2026-12) — socketpair, uid/gid, rt_sigsuspend

nginx on easyos now serves a real HTTP/1.1 200 through the supervisor-hosted
smoltcp/virtio-net stack (master forks a worker, worker accepts on the listening fd):

- `socketpair(53)`: the nginx master creates an AF_UNIX socketpair for its worker
  channel (`ngx_event_process_init`). The supervisor now implements it as paired
  in-memory stream endpoints (`NetFd::Unix` + `Net::unix` queues), wired into
  read/write/readv/writev/close and epoll readiness (EPOLLIN on pending bytes,
  EPOLLHUP|EPOLLRDHUP when the peer closes). Previously it was ENOSYS, so nginx
  logged `socketpair() failed (38: Function not implemented)` and the worker died.
- uid/gid: `getuid/getgid/geteuid/getegid` -> 0, `setuid/setgid/setgroups/getgroups`
  -> 0, `getppid` -> 1. The worker calls `setgid(65534)` before opening its config
  and previously exited on -ENOSYS (this was the last blocker after socketpair).
- `rt_sigsuspend(130)`: sleep 5ms and return -EINTR instead of a tight busy loop in
  the nginx master (no signal delivery yet).
- `time(201)` + `gettimeofday(96)` + `clock_gettime(228)`: epoch base 1704067200
  (2024-01-01) + easyos clock millis. nginx's `ngx_time_update` early-returns when
  `sec == 0` (its cached time starts at 0), leaving `ngx_cached_err_log_time.data`
  NULL and crashing `ngx_log_error_core`'s memcpy (rsi=0) — a nonzero epoch fixes it.

tests/easyos-nginx.sh now runs two phases: (1) `nginx -t` (config test + listen
socket) and (2) a `daemon off;` serving image booted with
`hostfwd=tcp:127.0.0.1:18081-:18080`, requiring `HTTP/1.1 200` and the
`NGINX-ON-EASYOS-SERVING` body. Verified on pod qemu+KVM:
`HTTP_RESPONSE: HTTP/1.1 200 OK | Server: nginx/1.26.3 | ...` and
`EASYOS_NGINX_PASS`. easyos-debian-dash and easyos-backend still PASS.

## easyos: FreeBSD dynamic ld-elf.so.1 progress — auxv retargeting (2026-12, WIP)

Started running a real FreeBSD dynamic /bin/sh (ld-elf.so.1 + libc.so.7 + libedit +
ncurses) on easyos. The easyos kernel builds Linux-numbered auxv (AT_HWCAP=16,
AT_CLKTCK=17, AT_RANDOM=25, AT_EXECFN=31, ...), while FreeBSD's rtld bootstrap reads
FreeBSD numbering (AT_CANARY=16, AT_CANARYLEN=17, AT_OSRELDATE=18, AT_NCPUS=19,
AT_PAGESIZES=20, AT_PAGESIZESLEN=21, AT_HWCAP=25, AT_HWCAP2=26).

Added `patch_freebsd_auxv` + `locate_initial_sp` in the easyos backend: because a
freshly spawned task is ST_SUSPENDED (SUP_GETREGS only reads parked ST_UNIX_SYSCALL
tasks, returning u64::MAX), the supervisor scans the top user-stack page for the
[argc][argv..][0][envp 0][auxv..] frame and retargets auxv entries in place before
start_task. Result: ld-elf.so.1 now gets past the initial auxv read and reaches its
rtld bootstrap (previously it never executed a single syscall); it currently dies at
`#PF rip=0` from a NULL function-pointer call inside rtld init (rbx/rdi=ld.so+0x3118,
rsi=0x9000000008). Next: trace the rtld init path / missing auxv (AT_OSRELDATE,
AT_PAGESIZES pointer validation) or TLS setup to finish FreeBSD dynamic /bin/sh on
easyos.

No regressions: easyos-freebsd-abi and easyos-multi-os (7/7) still PASS.

## Route B: user-space Linux ABI kernel server on easyos (2026-12)

Started the route-B Linux server: a pure user-space, MIT, no_std Linux ABI
kernel server (`tests/easyos/linuxserver/src/main.rs`) running on the new
kernel ABI v2 mechanisms (issue #8 implemented upstream as commit 44cf3f5:

- shared trap-frame page: `TCB_SET_TRAP_FRAME` / `TCB_SET_HANDLER` /
  `TCB_RESUME`; kernel writes the arch TrapFrame + event header into a Frame
  page the handler maps;
- `TCB_CREATE(vspace, entry, stack, arg)` + `TCB_SET_SPACE` + `TCB_SET_TLS`
  (no in-kernel ELF loader policy needed for new guests);
- `VSPACE_MAP(frame, va, rights)` / `VSPACE_UNMAP(va)` /
  `VSPACE_PROTECT(va, rights)` / `VSPACE_UNMAP_FRAME(frame)`;
- `OBJ_CREATE` type 6 = Frame, type 7 = VSpace; delegated faults go through the
  same shared trap page (pager model).

The server parses a static Linux ELF itself (no libc, raw `syscall` guest),
builds a VSpace from Frame objects, maps PT_LOAD segments + stack, creates a
TCB in that VSpace, binds the trap-frame page + handler notification, and
serves Linux syscalls by editing the shared trap-frame page directly (no SUP_*
debugger syscalls, no cross-address-space copies: guest frames are mapped into
the server via FRAME_MAP and into the guest via VSPACE_MAP).

Implemented syscalls in the prototype: write(1), mmap(9) with MAP_FIXED and
anonymous allocation, brk(12), getpid(39), exit(60)/exit_group(231), plus a
demand pager for fault events (allocates a frame, maps it at the fault VA,
resumes). Verified end to end on pod qemu+KVM:

```
[lsrv] linux server up
HELLO-FROM-LINUX-GUEST
MMAP-OK
[mk]   #PF addr=0x9100000000 (user) -> delegate/kill task
PAGER-OK
BYE-FROM-LINUX-GUEST
[lsrv] guest exit
EASYOS_LINUX_SERVER_PASS
```

Note: existing `src/backend/easyos_no_std.rs` still targets the old kernel
(kernel PoC patch with SUP_MMAP/SUP_FORK/SETFS/SET_BOOT_ARGV); the new kernel
ABI v2 removed those, so the old easyos backend needs migration to the new
mechanisms (or a rebased patch). The new `tests/easyos-linux-server.sh` is the
first server on the new ABI.

## Route B: user-space Linux server runs real Debian dynamic userland (2026-12)

The route-B Linux ABI server (`tests/easyos/linuxserver/src/main.rs`, pure
no_std Rust, MIT) now runs real Debian trixie dynamic binaries on easyos using
only the kernel's ABI v2 mechanisms (no SUP_* debugger syscalls):

- multi-process model (Proc table: VSpace, trap-frame Frame, guest VA->Frame
  map, fds, brk/mmap cursors, fs_base, wait state);
- ELF loader in userspace: ET_EXEC + ET_DYN (PIE) at a chosen bias, PT_LOAD
  segments mapped as Frame objects, PT_INTERP -> load ld.so with
  `--library-path /lib/x86_64-linux-gnu <prog> ...`;
- Linux initial stack: argc/argv/envp/auxv (AT_PAGESZ/ENTRY/PHDR/PHENT/PHNUM/
  BASE/RANDOM/PLATFORM/EXECFN/CLKTCK/HWCAP/UID..), 16-byte aligned;
- syscalls: read/write/open/openat/close/lseek/pread64/pwrite64/readv/writev/
  stat/fstat/lstat/newfstatat/mmap/mprotect/munmap/brk/access/dup/dup2/
  getpid/getppid/getuid/getgid/geteuid/getegid/gettid/set_tid_address/
  set_robust_list/uname/getcwd/chdir/mkdir/unlink/gettimeofday/getrlimit/
  time/clock_gettime/arch_prctl(FS)/sigaltstack/rt_sigprocmask/rt_sigaction/
  sched_getaffinity/prlimit64/getrandom/poll/ioctl/fcntl/futex/execve/
  exit/exit_group/fork/vfork/clone(no CLONE_VM)/wait4 + demand pager;
- fork: copies every guest Frame into a new VSpace, starts the child through a
  79-byte in-guest trampoline that restores the parent's full register set
  (incl. callee-saved r12-r15/rbx/rbp via the regs page) and jumps to the
  parent's saved RIP with rax=0;
- wait4 blocks the parent (no resume) until a child exits, then reaps and
  wakes it with the pid; scheduler round-robins parked tasks;
- guest memory access is FRAME_MAP-based (map the guest Frame cap into the
  server, read/write, unmap) — zero-copy, no cross-address-space memcpy.

Verified on pod qemu+KVM with kernel 44cf3f5 (ABI v2 + shared trap frames):

```
[eos-lsrv] phase 1: static raw Linux guest (write/mmap/brk/getpid/pager)
HELLO-FROM-LINUX-GUEST / MMAP-OK / BRK-OK / PID-OK / PAGER-OK / BYE-FROM-LINUX-GUEST
[eos-lsrv] phase 2: Debian trixie dynamic /bin/dash -> fork/exec /bin/cat /etc/os-release
DEBIAN-ON-LINUXSERVER
PRETTY_NAME="Debian GNU/Linux 13 (trixie)"
ID=debian
VERSION_ID="13"
EASYOS_LINUX_SERVER_PASS
```

Kernel gaps found while doing this are filed as easy-os-kernel issues #9-#12
(callee-saved regs not saved by the syscall fastpath; VSpace TLB flush on
non-current address spaces + 256 FRAME_MAP VA slots; VSpace/Frame ownership and
reclaim; shared-VSpace threads / initial full register frame / clock page /
wait status / GET_TLS). The server works around #9 with the in-guest
trampoline and #10 by running one guest per VSpace until the kernel fixes it.

## Kernel #15 (XSAVE init) fixed; Debian jq/rg/gzip run on easyos + linuxserver; 4-way bench

Kernel `2556188` initialises new-task FPU/XSAVE state (FCW=0x037f, MXCSR=0x1f80,
XSTATE_BV=0x7), closing easy-os-kernel#15. With kernel `2556188` + linuxserver
(`3ed74be` + persistent frame cache, wait4 loop fix, clock page ms, yield idle):

- Debian trixie `jq -n '{a:(1+2),b:"easyos"}'` on easyos prints `{"a":3,"b":"easyos"}`.
- Debian `rg --version` prints `ripgrep 14.1.1 features:+pcre2 ... PCRE2 10.43`.
- Debian `gzip -c bench.dat` emits a valid gzip stream.
- Two-phase test script PASS (static guest + dash -> fork/exec cat).

4-way raw-syscall benchmark (`tests/easyos/bench/bench.c`, 100k getpid, 50k
write(/dev/null), 1500 open/read/close, 30 fork+exec+wait4, 8x mmap+touch 2 MiB,
100M-iter CPU loop; same `chk` on every arm; ns):

| phase | native | QEMU/KVM Linux VM | QEMU/KVM easyos+lsrv | base-linux ptrace (native mode) |
|---|---|---|---|---|
| syscall | 12.3 ms | 12.9 ms | 360 ms | 2098 ms |
| write | 7.6 ms | 7.4 ms | 175 ms | 1105 ms |
| file | 3.7 ms | 1.8 ms | 20 ms | 104 ms |
| forkexec | 6.4 ms | 2.5 ms | 160 ms | 13.5 ms |
| mmap | 1.6 ms | 5.3 ms | 240 ms | 2.7 ms |
| cpu | 360 ms | 362 ms | 365 ms | 362 ms |
| total | 392 ms | 394 ms | 1.32 s | 3.69 s |

Notes: easyos guest clock is 100 Hz so per-phase numbers are multiples of 10 ms
(quantisation); easyos is ~3.4x native total, dominated by syscall-bound phases
(each guest syscall = trap -> server wakeup -> trap frame map/copy -> resume).
The base-linux ptrace supervisor adds ~2x syscall latency per syscall. The
base-linux + linuxserver arm (running the same linuxserver over emulated
TCB/VSpace/Frame primitives in easyrt linux.rs) is not yet wired; ptrace -
-translate mode hangs in the fork/exec phase.

## linuxserver optimization round 1 (2026-12): event loop + lazy VMAs + frame pool

Kernel 2556188 (XSAVE init, FPU defaults), linuxserver 0a20da3. Same bench guest
(100k getpid, 50k write(/dev/null), 1500 open/read/close, 30 fork+exec+wait4,
8x mmap+touch 2 MiB, 100M-iter CPU loop), all checksums equal:

| phase | native | QEMU/KVM Linux VM | easyos+lsrv before | easyos+lsrv after |
|---|---|---|---|---|
| syscall | 12.5 ms | 12.9 ms | 340 ms | 390 ms |
| write | 7.5 ms | 7.4 ms | 170 ms | 200 ms |
| file | 3.7 ms | 1.8 ms | 20 ms | 20 ms |
| forkexec | 6.4 ms | 2.5 ms | 140 ms | 20 ms |
| mmap | 1.6 ms | 5.3 ms | 230 ms | 170-190 ms |
| cpu | 360 ms | 362 ms | 365 ms | 370 ms |
| total | 392 ms | 394 ms | ~1.32 s | ~1.19 s |

Optimizations in 0a20da3:
- event loop: drain notifications non-blocking; only block in wait_notify when no
  task is parked (removed polling + per-syscall yield; slightly worse syscall
  number because the non-blocking notify_try adds one syscall when a task IS
  parked; total improved via other items).
- lazy memory: ELF/stack/brk/mmap/exec register VMAs; pages materialise on first
  fault; a fault populates a 32-page window of the VMA. munmap/exec walk only
  existing pages.
- frame recycling pool (zero on reuse): per-page OBJ_DESTROY walked all page
  tables on unmap/exit and cost more than allocating; pooled frames + lazy exec
  cut fork+exec from 140 ms to 20 ms and mmap from 230 to ~180 ms.
- COW fork was attempted (RO remap + fault-time copy) but broke forked children
  (stale TLB after VSPACE_PROTECT on the parent; needs kernel-side TLB
  invalidation for remote/current VSpace protection); reverted to pooled eager
  copy.

Still syscall-bound (~2-3.5 us/syscall vs 0.12 us native); next gains need
kernel mechanisms: batch VSpace map/unmap, cheap Frame reclaim / VSpace clone,
kernel-side syscall fast path, higher-resolution clock page.

## Section 4: base-linux + the SAME linuxserver, no ptrace (easyrt 85763b7)

easyrt `src/linux.rs` now emulates the ABI v2 mechanism primitives on plain
Linux:

- Frames = offsets in a shared backing memfd (mapped once in the server; guest
  processes map slices with MAP_SHARED|MAP_FIXED). `FRAME_MAP` returns a host
  pointer, so gread/gwrite is a plain memory access.
- VSpaces = server-side VA->frame mapping tables; `TCB_CREATE` records
  entry/rsp; `TCB_TASK_START` forks a guest process that installs the mappings
  and enters the image; `TCB_SET_TLS`/`GET_TLS`, `TCB_RESUME`, `TASK_STATE`,
  `TASK_KILL`, `VSPACE_MAP/UNMAP/PROTECT`, `NOTIFY_TRY/WAIT_NOTIFY` (futex
  event page) are implemented.
- Guest syscalls are trapped **in-process** with Syscall User Dispatch
  (`PR_SET_SYSCALL_USER_DISPATCH` + SIGSYS handler on an alt stack):
  the handler writes the TrapFrame into the shared page, parks on a futex;
  the server (a different Linux process) services it and wakes the handler.
  Guest faults arrive as SIGSEGV with the same park/resume path. No ptrace.
- linuxserver gained `#[cfg(target_os = "linux")]` conditionals only (clock
  source); the same `main.rs` builds for `x86_64-unknown-none` (easyos) and
  `x86_64-unknown-linux-gnu` (base-linux).

4-way benchmark (same guest, same checksum, run-bench.sh, 1 iteration shown;
easyos guest clock is 100 Hz so its phases quantise to 10 ms):

| arm | syscall | write | file | forkexec | mmap | cpu | total |
|---|---|---|---|---|---|---|---|
| native | 12.2 ms | 7.5 ms | 3.8 ms | 6.5 ms | 1.8 ms | 358 ms | 390 ms |
| QEMU/KVM Linux VM | 13.0 ms | 7.9 ms | 1.9 ms | 2.5 ms | 5.0 ms | 362 ms | 394 ms |
| base-linux + linuxserver (SUD/SIGSYS) | 1.16 s | 572 ms | 51 ms | 22 ms | 245 ms | 360 ms | 2.41 s |
| QEMU/KVM easyos + linuxserver | 390 ms | 200 ms | 10 ms | 20 ms | 140 ms | 370 ms | 1.13 s |

The base-linux arm is slower than easyos because each guest syscall goes
process->process (SIGSYS/futex wakeup of the server + wakeup of the guest)
on one host CPU; easyos spends less per trap. Both share the same server code
and both are dominated by the trap round-trip (pure CPU is identical to native).

Verified on base-linux too: Debian trixie `/bin/dash -c 'echo ...; cat /etc/os-release'`
runs through linuxserver (prints PRETTY_NAME/ID/VERSION_ID).

## Round 2: kernel cf76bcc + easyrt 4c81da8 (TCB_RESUME_WAIT, clock_ns, Frame reclaim)

Kernel cf76bcc (TLB shootdown IPI + per-VSpace PCID + USER implied, ClockPage
TSC counter/hz/ns, Frame deferred-free, TCB_RESUME_WAIT) and easyrt 4c81da8
(clock_ns, clock_counter, resume_and_wait). linuxserver cf35f0a:

- guest clock_gettime/gettimeofday/time use easyrt::clock_ns() (TSC-interpolated
  ns on easyos, clock_gettime on base-linux): no more 100 Hz quantisation.
- server resumes the guest and blocks for the next trap in one invoke:
  e::resume_and_wait(tid, notif) = TCB_RESUME_WAIT (seL4 ReplyRecv analogue).
- frame recycling pool kept (OBJ_DESTROY still revokes caps across tasks; too
  expensive per page on munmap/exit).
- COW fork re-enabled attempt failed on cf76bcc: with two tasks sharing a Frame
  the child's trap frame comes back with the parent's registers after both
  fault/resume (kernel issue #18; kernel's own single-task cow_regress passes).
  Reverted to pooled eager copy.

4-way benchmark (same guest, same checksum, kernel cf76bcc, easyrt 4c81da8):

| arm | syscall | write | file | forkexec | mmap | cpu | total |
|---|---|---|---|---|---|---|---|
| native | 12.3 ms | 7.2 ms | 3.9 ms | 7.7 ms | 1.5 ms | 359 ms | 391 ms |
| QEMU/KVM Linux VM | 13.3 ms | 8.0 ms | 1.8 ms | 3.0 ms | 6.6 ms | 364 ms | 399 ms |
| base-linux + linuxserver (SUD) | 1.14 s | 561 ms | 57 ms | 22 ms | 253 ms | 360 ms | 2.39 s |
| QEMU/KVM easyos + linuxserver | 328 ms | 138 ms | 20 ms | 28 ms | 209 ms | 353 ms | 1.08 s |

easyos total 1.08 s (was 1.13-1.32 s in round 1): syscall 390->328 ms,
write 200->138 ms, forkexec 20-42 ms, mmap 140-234 ms (noisy).

## Round 3: guest vDSO + base-linux spin/pinning

- linuxserver acc866d: tiny no-libc vDSO (tests/easyos/linuxserver/vdso/vdso.c)
  compiled by build.rs and mapped at 0x7f00_0000_0000 (8 pages) into every guest
  VSpace (spawn/exec/fork), AT_SYSINFO_EHDR in auxv. Exports __vdso_clock_gettime,
  __vdso_gettimeofday, __vdso_time, __vdso_clock_getres, __vdso_getcpu reading
  the easyos clock page (CLOCK_VA 0x80_2000_0000: ns + TSC counter/hz). glibc
  resolves clock_gettime/gettimeofday/time via vDSO -> no syscall trap.
  Verified: clocktest prints vdso=7f0000000000 with valid timestamp; two-phase
  test PASS; bench fail=0.
- easyrt 8d220fe (base-linux): spin ~20k iterations before futex_wait on both
  sides of the trap handshake; guest pinned to CPU 1, server to CPU 0. On a
  multi-core host the trap->server->resume handshake now completes in parallel
  without a context switch.

4-way bench (same guest, same checksum; kernel cf76bcc, easyrt 8d220fe):

| arm | syscall | write | file | forkexec | mmap | cpu | total |
|---|---|---|---|---|---|---|---|
| native | 12.3 ms | 7.2 ms | 3.9 ms | 7.7 ms | 1.5 ms | 359 ms | 391 ms |
| QEMU/KVM Linux VM | 13.3 ms | 8.0 ms | 1.8 ms | 3.0 ms | 6.6 ms | 364 ms | 399 ms |
| base-linux + linuxserver (SUD, pinned+spin) | 189 ms | 94 ms | 9 ms | 87 ms | 230 ms | 360 ms | 968 ms |
| QEMU/KVM easyos + linuxserver (vDSO) | 288 ms | 147 ms | 9-20 ms | 32-43 ms | 220-288 ms | 362 ms | 1.07-1.15 s |

base-linux arm improved ~2.5x (2.39 s -> 0.97 s; syscall 11.4 us -> 1.9 us per
syscall) and is now slightly faster than easyos on syscall-bound phases, since
both sides spin on separate cores instead of paying a scheduler switch. easyos
syscall 328->288 ms (resume_and_wait + fewer server invokes), write 138->147 ms
(noise). forkexec in base-linux rose because fork now also copies the vDSO
pages.

## Round 4: base-linux hang fixed + fault-window optimization

easyrt commits (base-linux v2 monitor):
- `b476f5d`: `easy_enter_frame` no longer pushes onto the guest stack (a COW
  fork child's first push faulted on the read-only stack page and the fault
  handler clobbered the trap frame being read -> child looped at
  `easy_enter_frame`).
- `d4bccf9`: per-task command buffers in the shared backing memfd (the single
  shared scratch area let one task's queued CMD_MAP be applied to another task's
  VSpace; repeated fork/exec corrupted mappings and livelocked the guest);
  `OBJ_DESTROY` matches frame/vspace ids (CAP_OBJID returns the frame/vspace
  index); VMAPS evicts entries of destroyed vspaces.
- `6bc879b` / `6f58eba`: blocked-task mask so `wait_notify` does not spin on a
  task the server blocked in wait4, and returns on a parked non-blocked task.

linuxserver commits: `56325ef` (real-workload fixes), `27eb61b` (rootfs fault
window 512 pages, anon 64; pooled Frames keep their server FRAME_MAP).

Real-workload benchmark (KVM pod, kernel `ac5a43d`, big.json 954 KB /
text.txt 4.4 MB, wall-clock ms incl. fork+exec of dash):

| workload | native | base-linux+linuxserver | easyos+linuxserver |
|---|---|---|---|
| jq `length` | 32 | 308-358 | 296-399 |
| rg `-c NEEDLE` | 4 | 140-208 | 184-215 |
| gzip `-c text > /dev/null` | 16 | 116-155 | 117-154 |
| dash 40x cat text > /dev/null | 119 | 2792-3652 | 2086-2969 |

easyos dash 10x profile (rdtsc): 601 faults, 7683 pages populated (rootfs 6172,
anon 1304); `fwork` 350 M, `fwait` 400 M, `swork` 103 M, `swait` 240 M cycles
of 1.32 G total. `ppalloc` 257 M and `ppmap` 279 M are dominated by per-page
FRAME_MAP/VSPACE_MAP invokes (~1.3k / ~1.0k cycles each; pooled frame hits
6365, misses 1420). Next: batch the VSPACE_MAP invokes (one command for N
pages) and 2 MiB huge pages for anonymous mmap/brk.

## Round 5: kernel bdd0e10 / 034ff7c + NX/EXEC + FRAME_MAP collision fix

Kernel commits adopted:
- `bdd0e10`: FRAME_MAP supports 4K/2M/1G (size-aligned VAs), explicit
  VSPACE_SPLIT (method 14), NX-by-default (map::EXEC = bit 3), user-pointer
  page-table walks, aarch64/riscv FPU, self-test removal.
- `c77b01d`: SMP on x86_64/aarch64/riscv64 + TCB_SET_AFFINITY/CPU_COUNT/CORE_ID
  (65-67).
- `034ff7c` (fixes issue #19): map_frame_into scans 4096 VA slots for a free VA
  (idempotent re-map of the same Frame), vspace_map_frame_into_root refuses to
  overwrite a different Frame's mapping (no more wrong frame_refs decrement).
  Before this fix a server with >256 live Frames got VA collisions: a cached
  server VA aliased another Frame and live Frames were freed early (trap-frame
  page filled with code bytes -> intermittent gzip SIGSEGV).

easyrt: `b5b0628` set_affinity/cpu_count/core_id wrappers.

linuxserver: `1a7c265` requests P_EXEC (map::EXEC bit 3) for PF_X ELF segments,
vDSO pages and mmap PROT_EXEC (required by the NX-by-default kernel ABI).
Pooled Frames keep their server FRAME_MAP (fmap_forget only on explicit
unmap/exit), and the kernel now gives each live FRAME_MAP a unique VA.

Microbench (bench.c, KVM, 1 iteration, kernel 034ff7c):

| arm | syscall | write | file | forkexec | mmap | cpu | total |
|---|---|---|---|---|---|---|---|
| native | 12.3 ms | 7.3 ms | 3.7 ms | 4.8 ms | 1.5 ms | 356 ms | 386 ms |
| base-linux + linuxserver | 180 ms | 90 ms | 8.9 ms | 90 ms | 418 ms | 356 ms | 1.14 s |
| QEMU/KVM easyos + linuxserver | 279 ms | 140 ms | 17.3 ms | 46 ms | 55 ms | 354 ms | 880 ms |

(easyos total was 1.13-1.15 s in round 3; mmap 140 -> 55 ms, syscall 288 -> 279 ms.)

Real workloads (KVM, kernel 034ff7c, wall-clock ms incl. fork+exec of dash):

| workload | native | easyos round 4 (ac5a43d) | easyos round 5 (034ff7c) |
|---|---|---|---|
| jq `length` | 32 | 296-399 | 252-255 |
| rg `-c NEEDLE` | 4 | 184-215 | 117 |
| gzip `-c text > /dev/null` | 16 | 117-154 | 98-101 |
| dash 40x cat text > /dev/null | 119 | 2086-2969 | 1396-1445 |

easyos dash 10x profile (rdtsc): total 855 M cycles; fwork (server fault
handling) 53 M, fwait (guest run + trap round trip) 399 M, swork 49 M, swait
240 M; 601 faults / 7476 pages populated (rootfs 6172, anon 1304), ppalloc
19 M, ppmap 38 M, ppcopy 10 M. Remaining cost is now dominated by guest
execution + trap round-trip latency, not by the pager.

## Round 6: final numbers (kernel d5369f4, 2 MiB huge pages, fastlib extension)

Kernel: `d5369f4` (includes FRAME_MAP unique-VA fix #19, NX/EXEC, 2 MiB PML4
PTE_USER fix #20, SMP + affinity, MAX_EP=1024 which regresses delegated
syscalls — issue #21). easyrt: `c31836e` (vspace_split, affinity).

linuxserver commits in this round:
- `596081a` 2 MiB huge pages for anonymous mmap/brk (untyped 2M frames, split
  on partial munmap/mprotect/fork)
- `d9fc75d` huge-page guard in populate_page; anon-only huge policy
  (file-backed huge copies 2 MiB/segment eagerly and was slower: 431 vs 371 ms)
- `b91c906` fastlib: uname/getrlimit/sched_yield
- `406ce47` execve borrows the ELF from rootfs (no per-exec libc clone), VMA
  list sorted + binary search in vma_for
- `adee912` drop 2M PML4 PTE_USER workaround (kernel #20 fixed)

Real workloads (KVM, wall-clock ms incl. fork+exec of dash, same Debian
userland/data; VM arm uses the same binaries in a Linux initramfs):

| workload | native | QEMU/KVM Linux VM | base-linux+linuxserver | easyos+linuxserver |
|---|---|---|---|---|
| jq `length` | 27 | 28 | 599* (308-358 earlier) | 257 |
| rg `-c NEEDLE` | 3 | 3 | 210* (140-208 earlier) | 117 |
| gzip `-c text > /dev/null` | 13 | 26 (status 512: initramfs ts warning) | 155* (116-155) | 101 |
| dash 40x cat text > /dev/null | 87 | 27-28 | 3926* (2792-3652) | 1368 |

(* base-linux numbers taken while the host was loaded; earlier quiet runs shown
in parentheses. VM runs from a RAM initramfs so its I/O is memory-speed; native
and base-linux read the files from the pod's /tmp.)

Microbench bench.c (KVM, 1 iteration):

| arm | syscall | write | file | forkexec | mmap | cpu | total |
|---|---|---|---|---|---|---|---|
| native | 12.1 ms | 7.1 ms | 3.5 ms | 6.2 ms | 1.3 ms | 355.9 ms | 386 ms |
| base-linux + linuxserver | 181 ms | 87-92 ms | 8.2-9.2 ms | 53-61 ms | 225 ms | 356 ms | 911-925 ms |
| easyos + linuxserver (034ff7c) | 276 ms | 140 ms | 17.3 ms | 45.7 ms | 55.9 ms | 354 ms | 877 ms |
| easyos + linuxserver (d5369f4) | 478 ms | 230 ms | 25.3 ms | 45.5 ms | 52.1 ms | 355 ms | 1187 ms |

The d5369f4 regression is kernel issue #21 (MAX_EP=1024 makes
dequeue_from_eps scan ~1 MiB per delegated syscall, +2 us/syscall). easyos
mmap is 52-56 ms (2 MiB huge pages, ~4x better than the 225 ms base-linux arm).
cpu is identical to native on both arms (guest code runs on hardware).

## Round 7: kernel d7ea33e (issue #23 fresh-map TLB split) + bench re-check

Kernel `d7ea33e` (on top of `8f7c671` + `677b05a` #22):
- fresh VSPACE_MAP (slot previously non-present) only bumps the per-VSpace TLB
  generation — no remote shootdown IPI when the server materialises guest
  pages while the guest runs on another core;
- unmap/protect/split/replace are synchronous (global TLB epoch + per-core ack);
- VSPACE_GENS lock; ktest x86 291 / aarch64 261 / riscv64 261 pass.

Microbench (bench.c, KVM, smp 1, kernel d7ea33e):

| arm | syscall | write | file | forkexec | mmap | cpu | total |
|---|---|---|---|---|---|---|---|
| native | 12.1 | 7.1 | 3.5 | 6.2 | 1.3 | 355.9 | 386 |
| easyos+linuxserver | 244.7 | 109.7 | 13.5 | 49.8 | 40.2 | 367.4 | 827 |

Real workloads (kernel d7ea33e, smp 1, KVM): jq 255 ms, rg 115 ms, gzip 97 ms,
dash 40x cat 1373 ms (all status=0).

Doorbell ring: prototyped three ways on d7ea33e (user-space spin in the main
loop; reduced notify_try polling; dedicated ring thread via TCB_THREAD_CREATE
with a software lock on the shared `procs`). Functionally works (1640 ring
requests served, status 0) but each variant is slower than the trap path on
dash 40x (2211–3458 ms vs 1373–1409 ms): the guest spin loop and the server's
trap path still contend on the common server state and scheduler, and only
fresh-map TLB IPIs were removed (protect/unmap stay synchronous). Ring code is
not committed; design stays in docs/DOORBELL-RING.md.

## Round 8: kernel 7f3ceeb (issue #24 x86 start_arg) + SQLite workload

Kernel `9116639` (in `7f3ceeb`, issue #24): x86_64 `enter_user_iretq` now loads
`start_arg` (`rcx`) into both guest `%rdi` and `%rdx` (Linux process-entry
`rtld_fini`). Before, `%rdx` held `stack_top`, so static glibc `_start` passed
the stack pointer to `__libc_start_main` as `rtld_fini`; `__cxa_atexit`
registered it and exit jumped to the NX stack -> `#PF addr=0x801ffffdc0`,
stdio unflushed. Verified with minimal static glibc (`hello static` + malloc
prints and exits cleanly) and the SQLite workload (server clean, no workaround).

Server fixes found while bringing up static glibc + SQLite:
- `4aa04b2`: AT_PHDR computed from the PT_LOAD covering `e_phoff` (not `e_phoff`;
  static non-PIE linked at `0x40000000`), `readlink/readlinkat` for
  `/proc/self/exe`, vDSO pages RWX for static glibc self-relocation.
- `3fdafc2`: `pread64`/`read` at/past EOF return 0 without slicing an empty
  rootfs entry — SQLite probes past EOF on a freshly created empty DB; the
  out-of-range slice panicked the server (exit code 1, silent).
- base-linux (easyrt `0584d20`, `src/linux.rs`): Syscall User Dispatch allowed
  region was `[64 KiB, 4 GiB)`, which exempted guests linked below 4 GiB
  (`0x40000000`) from trapping: the guest executed REAL host syscalls with its
  own pointers, silently corrupting SQLite results (`qsum` differed per run).
  Now the allowed region is only the `rt_sigreturn` trampoline page; monitor
  syscalls run with SELECTOR=0. base-linux SQLite now deterministically matches
  native (`qsum=29188047090`, db FNV hash `17864490353629323247`).

SQLite workload (`tests/easyos/bench/real_sqlite.c`): 5000 inserts in 50 txns
with text+blob, index, 200 indexed queries, 500 updates + 100 deletes in a txn,
count/sum. KVM pod, smp 1:

| arm | ms | rows | qsum | db hash |
|---|---|---|---|---|
| native (static, KVM host) | 30–35 | 4900 | 29188047090 | matches |
| easyos + linuxserver (kernel 7f3ceeb) | 45–46 | 4900 | 29188047090 | matches |
| base-linux + linuxserver (easyrt 0584d20) | 66–69 | 4900 | 29188047090 | matches |

Real-workload regression on kernel 7f3ceeb (smp 1, KVM): jq 266 ms,
rg 123 ms, gzip 99 ms, dash 40x cat 1403 ms, all status=0.

## Round 9: kernel 5f1d792 (issue #25 O(1) object/cap free-slot hints) + jq profile

Kernel `6a282be` (in `5f1d792`, issue #25): `OBJ_HINT` / `LIVE_OBJS` counter in
`object.rs` and `CapTable.next_free` in `cap.rs` replace the per-create
linear scans from slot 0 (O(N^2) with ~5000 live Frames). Profile on jq:
`OBJ_CREATE(Frame)` 150.6M cycles / 5036 calls -> 20.7M cycles; fault handler
181M -> 42M cycles; total jq server loop 625M -> 492M cycles.

Real workloads (KVM pod, smp 1, kernel `5f1d792`):

| workload | native | easyos (7f3ceeb) | easyos (5f1d792) | ratio vs native |
|---|---|---|---|---|
| jq `length` | 27 ms | 255–266 ms | 208–216 ms | ~7.8x |
| rg `-c NEEDLE` | 3 ms | 115–123 ms | 96–100 ms | ~32x |
| gzip `-c text > /dev/null` | 14 ms | 97–101 ms | 91–92 ms | ~6.5x |
| dash 40x cat | 88 ms | 1368–1403 ms | 1395–1398 ms | ~15.9x |
| SQLite | 31 ms | 45–46 ms | 45–46 ms | ~1.45x |

(smp 2: jq 215 ms, rg 96 ms — unchanged; remaining jq cost is guest run/wait
312M cycles + rootfs page copy ~30M + fault/mmap plumbing.)

Other experiments this round: shrinking the fault window (512/64 -> 16 pages)
made jq slower (368 ms); enlarging (4096/256) was flat (210–214 ms) — kept at
512/64. Kernel now also has batch VSPACE MAP_RANGE/UNMAP_RANGE (`b47811b`,
issue #23) ready for a server-side batching pass.

## Round 10: server exit path skips per-page VSPACE_UNMAP; huge-pages not available in seL4 ABI

Direction from kernel side (issue #23 comment): batch VSPACE_MAP_RANGE / UNMAP_RANGE
are retracted (not seL4 ABI; `c39bb1c`/`b47f99f` reverted). Kernel main is
`1f1a7b9` (same mechanism as `5f1d792`, only reverts after it).

Profile of jq on `1f1a7b9`: destroy_proc_space 105.9M cycles, of which per-page
VSPACE_UNMAP 105.6M (`[DT clear=105654054 unmap=108863576 nunmap=5862]`) — because
each unmap is a synchronous cross-core TLB shootdown (issue #23 design). Since
the VSpace is destroyed immediately afterwards (OBJ_DESTROY(VSpace) frees all
page tables in one kernel pass), server `destroy_proc_space` now uses
`clear_proc_mem_opt(p, true)`: no per-page unmap, only drop Proc-local Frame
refs (pooled frames stay mapped in the server). exec path keeps per-page unmap
(VSpace reused). Frames still owned by the server pool remain live so
`free_user_space()` keeps their mappings (the Frame object's page is not
reclaimed by free_user_space due to is_live_object_frame).

Results (KVM, smp 1, kernel `1f1a7b9`):

| workload | native | easyos before (5f1d792) | easyos now | ratio |
|---|---|---|---|---|
| jq `length` | 27 ms | 208–216 ms | 158–173 ms | ~6.1x |
| rg `-c NEEDLE` | 3 ms | 96–100 ms | 85 ms | ~28x |
| gzip `-c text > /dev/null` | 14 ms | 91–92 ms | 84 ms | ~6.0x |
| dash 40x cat | 88 ms | 1395–1398 ms | 1366 ms | ~15.5x |
| SQLite | 31 ms | 45–46 ms | 45–46 ms | ~1.45x |

## Round 11: further profile — where jq's remaining ~170 ms goes

Profile on kernel `1f1a7b9` (KVM, smp1, linuxserver f395cb6 + probe instrumentation):

jq `length` big.json (954 KB, 171 ms vs native 26 ms), total server loop 433M cycles:
- `wait` (resume_and_wait for 748 events): 302M cycles (~70%) — this is
  **guest execution + trap round-trip**, not server work (measured by taking
  rdtsc around resume_and_wait; each event takes 0.1–5M cycles, bimodal).
- `fault` handling: 41.9M (229 faults, 5129 pages populated)
- `populate_page`: 40.5M (alloc 24.2M, VSPACE_MAP 4.5M, copy ~12M)
- syscalls: 519 calls = 14.7M cycles (28k/call? no: 14.7M/519 = 28k cycles — wait,
  includes first-touch stack/reading pointer args via gread which populates pages)
- `wait_notify` (idle): 1.2M
- `destroy_proc_space`: now ~0 (skips unmap; OBJ_DESTROY VSpace 0.5M)

`jq -n 1` (no input) = 78 ms easyos vs 2 ms native: 128 faults, 1781 pages
populated, wait 140M / total 183M cycles; this is the **startup/dynamic-link
cost floor** (ld.so + libc + libjq + libonig + libm + libgcc_s page faults).
jq on a 101 KB file = 84 ms vs big.json 171 ms, so ~80 ms is startup and
~90 ms is data processing (populate/scan of the JSON buffer).

Other experiments this round:
- `GLIBC_TUNABLES=-AVX2,-AVX` removal: neutral (171 vs 170 ms); kept original.
- Eagerly populate every rootfs page on first fault: hangs (guest fault storm
  because huge forward window overflowed frames / mapping loop issue) — reverted.
- Server/guest affinity pinning on smp2: dash 1364 (smp1) vs 1371 (smp2) — no
  gain (server and guest already run on separate host CPUs; kernel's AP
  scheduling/PCID works).
- Kernel #22 (TCB_SET_SPACE + OBJ_DESTROY old VSpace at exec) is still OPEN;
  the exec path still reuses the VSpace with per-page unmaps, which shows up in
  dash's exec cost (129M cycles for 41 execs ~ 3.1M/exec) — full VSpace swap
  would cut exec significantly once #22 is safe.

Final numbers (kernel `1f1a7b9`, smp1, KVM): jq 171 ms (6.6x), rg 88 ms (29x),
gzip 85 ms (6.5x), dash 1344 ms (15.3x), SQLite 45 ms (1.45x), all status=0.

## Round 12: kernel a6dad52 + easyrt 4bdef99 (seL4 fault endpoints, ABI cleanup) verified

Kernel `a6dad52` (on top of `1f1a7b9`):
- `ba4a7a8` remove legacy Notification->IRQ binding (IRQHandler only);
- `d9f87b1` remove single-word `SYS_RECV` and `SYS_SPAWN`; `RECVV`/`TCB_M_SPAWN`;
- `a6dad52` supervisor notification faults -> seL4 fault endpoint
  (`TCB_SET_FAULT_ENDPOINT` is the only fault-supervision interface, fault
  message badge = faulting tid, one-shot IPC Call); trap-frame delegation
  handler (`TCB_SET_HANDLER`) is kept for shared-trap-frame syscall/fault
  delegation (which is what linuxserver uses); pending-exit table fixes
  SYS_WAIT race for recycled task slots.
easyrt `4bdef99`: drops SYS_RECV/SYS_SPAWN usage, IRQHandler model,
  `set_fault_endpoint`/`set_timeout_endpoint` replace `set_supervisor`.
linuxserver uses `set_handler` + shared trap frame (unchanged interface), so no
server changes needed; rebuilt with easyrt 4bdef99 and verified on a6dad52.

Results (KVM, smp1, kernel `a6dad52`, easyrt `4bdef99`):
- easyos+linuxserver: jq 170-176 ms, rg 84-87 ms, gzip 84-86 ms, dash 40x cat
  1351-1366 ms, SQLite 45-46 ms (rows=4900 qsum=29188047090), all status=0.
- base-linux+linuxserver: jq 332 ms, rg 206 ms, gzip 248 ms, dash 4026 ms,
  SQLite 40 ms (qsum matches) — all status=0.
- native: jq 26-27 ms, rg 3 ms, gzip 13-14 ms, dash 88 ms, SQLite 31 ms.
No regressions vs 1f1a7b9. (Note: one rebuild run accidentally built the gzip
image with `gzip -c ...` without `> /dev/null`, writing a gzip stream to the
serial console: 1.4 s; rebuilt with the correct command -> 84 ms.)

## Round 13: seL4 fault-endpoint linuxserver + kernel hot-path fixes (KVM, smp1)

Kernel `b33a53d`..`ee919f1`, easyrt `4565d59`+`513b937`, linuxserver `9505601`.

Changes this round:
- linuxserver migrated from the old shared trap-frame page + Notification handler
  to the seL4 delegation model: `TCB_SET_FAULT_ENDPOINT` + `TCB_SET_DELEGATE`,
  one-shot fault-endpoint Calls `[kind, addr, rip, err]` with badge = tid,
  `TCB_READ_REGS`/`TCB_WRITE_REGS` for the register context, `SYS_REPLY` to
  resume, `TCB_SaveCaller` + `CAP_M_REPLY` for deferred wait4 replies,
  `CAP_M_DELETE` for VSpace teardown.
- kernel `b33a53d`: `unmap_frame_everywhere` skipped DEAD/UNUSED tasks (their
  cr3 may already point at a freed VSpace) — fixed a #GP in `unmap_frame`
  after fork/exec workloads.
- kernel `da501ef`: `CAP_Mutate` only rebuilds the endpoint index when the cap
  is an Endpoint (was O(N^2) over 5000 Frame caps per process).
- kernel `04371aa`: `free_user_space` uses a sorted owned-frame range snapshot
  + binary search per leaf instead of 3 full object-table scans per leaf
  (VSpace destroy of a 5000-page process: ~12 ms -> <1 ms).
- kernel `ee919f1`: `FRAME_MAP` VA window 4096 -> 16384 slots.
- easyrt `513b937`: `untyped_retype_frames(untyped_slot, offset, count)` — a
  thin wrapper over seL4 batched `Untyped_Retype` (caller owns the Untyped
  capability; no hidden arena). linuxserver refills its Frame pool with one
  64-Frame retype from a server-owned untyped region.

Results (KVM, smp1, 4-workload real bench):
- easyos+linuxserver: jq 173 ms, rg 79 ms, gzip 84 ms, dash 1266 ms (all status=0)
- native: jq 28 ms, rg 4 ms, gzip 13 ms, dash 35 ms
- base-linux+linuxserver: jq 425 ms, rg 234 ms, gzip 194 ms, dash 5295 ms
- Linux VM: jq 29 ms, rg 2 ms (gzip arm reported status=512: shell redirect
  is not applied by the minimal VM init path; the workload itself completed).
Compared with round 12 (easyos jq 170-176, rg 84-87, gzip 84-86, dash 1351-1366),
rg improved ~6% and dash ~7%; jq/gzip are within noise.

## Round 14: kernel user-#PF logging removed from the hot path

Kernel `ee919f1`..HEAD: user-mode #PF and user exceptions no longer print a
line to the COM1 serial console (the demand-paging / fault-endpoint delivery
path is normal operation; only kernel-mode faults/exceptions log + halt).
The serial line cost ~50 synchronous port writes per page fault.

Results (KVM, smp1, 4-workload real bench):
- easyos+linuxserver: jq 62 ms, rg 23 ms, gzip 33 ms, dash 224 ms (all status=0)
- native: jq 28 ms, rg 4 ms, gzip 14 ms, dash 44 ms
- base-linux+linuxserver: jq 366 ms, rg 182 ms, gzip 135 ms, dash 4037 ms
- Linux VM: jq 28 ms, rg 2 ms, gzip 25 ms (status=0 after the cpio mtime fix)

Ratios vs native: jq ~2.2x, rg ~5.8x, gzip ~2.4x, dash ~5.1x (was ~6x / ~20x /
~6.5x / ~36x before this round).
Remaining jq profile (cycles): total 148M — wait 55M (fault-endpoint trap
round-trip + guest execution), fault handling 53M (populate_page 53M:
alloc 41M incl. Frame retype + server-side zeroing, vmap 5M), syscall
dispatch 16M, destroy 8M.

## Round 15: Frame-pool dirty flag + full-page rootfs no-prezero; bench log parsing

linuxserver (uncommitted round-15 changes):
- Frame pool entries carry a `dirty` flag: a Frame recycled from a guest mapping
  is zeroed before reuse, while a freshly kernel-retyped Frame (seL4
  Untyped_Retype clearing) is already zero and skips the server-side zeroing.
- A lazy rootfs page whose entire 4 KiB is overwritten by the image (and the
  image really has all 4096 bytes) is allocated without pre-zeroing.
- run-real-bench.sh: strip CR and take the first REAL line from VM/easyos logs
  (the boot log prefixes the line with ESC/CR sequences).

Results (KVM, smp1, 4-workload real bench, SKIP_VM=1 for the re-run):
- easyos+linuxserver: jq 57 ms, rg 21 ms, gzip 31 ms, dash 233 ms (all status=0)
- native: jq 28 ms, rg 5 ms, gzip 13 ms, dash 39 ms
- base-linux+linuxserver: jq 294 ms, rg 205 ms, gzip 148 ms, dash 6094 ms
- Linux VM (previous run, same kernel): jq 29 ms, rg 2 ms, gzip 25 ms status=0

Ratios vs native: jq ~2.0x, rg ~4.2x, gzip ~2.4x, dash ~6.0x.
Remaining jq profile (cycles): total 152M — wait 55M (fault-endpoint round-trip
+ guest execution), fault handling 55M (populate_page 53M: alloc 42M incl.
kernel retype + server zeroing 16M, vmap 5M), syscall dispatch 16M, destroy 8M.

## Round 16: batched VSpace map/unmap/protect (kernel a7ab601)

New seL4-style mechanism batching (same shape as batched Untyped_Retype):
- `VSPACE_M_MAP_RANGE` (15): map up to 64 consecutive 4 KiB Frames in one
  invoke; per-cap rights check, all-or-nothing, one TLB notification.
- `VSPACE_M_UNMAP_RANGE` (16): unmap up to 4096 consecutive pages, one
  synchronous shootdown.
- `VSPACE_M_PROTECT_RANGE` (17): protect up to 4096 consecutive pages, one
  synchronous shootdown.
linuxserver uses them for COW fork (contiguous runs mapped into the child and
protected in the parent in batches) and for exec/exit cleanup.

Results (KVM, smp1, 3 runs each, easyos+linuxserver):
- jq 55/59/60 ms (native 27 ms)
- rg 21/20/19 ms (native 3 ms)
- gzip 43/31/30 ms (native 13 ms)
- dash 192/199/213 ms (native 38 ms) — was 233 ms, fork/exec cost down ~15%
ktest x86_64 KVM 785/785 PASS (24 new vbatch_* checks); base-linux regress 7/7;
servers base-linux regressions 7/7.

## Round 16b: VDSO pages mapped with VSPACE_MAP_RANGE

map_vdso now allocates all VDSO_PAGES frames and maps them into the new
process with one VSPACE_MAP_RANGE call (per-page fallback if the batch is
refused). Attempted exec-time VSpace swap (build the new image in a fresh
VSpace, TCB_SET_SPACE, CAP_DELETE the old one) was reverted: after the switch
the dynamic linker faulted at a low address, so exec still reuses the VSpace
with batched unmaps. Remaining exec cost is the per-page ELF/stack faults.

Results (easyos KVM, 3 runs): jq 55/56/57 ms, rg 23/20/20 ms, gzip 31/36/30 ms,
dash 201/205/204 ms (all status=0).

## Round 16c: fault-window populate maps Frames in batches (VSPACE_MAP_RANGE)

handle_fault now calls populate_window: the forward window (512 pages for
rootfs-backed VMAs, 64 for anon) allocates all Frames and maps them with one
VSPACE_MAP_RANGE per 64 pages instead of one VSPACE_MAP per page; contents are
copied through the server's FRAME_MAP views. Per-page fallback if a batch is
refused; the faulting page is mandatory, the rest of the window is best-effort.

jq profile (cycles): total 152M -> 132M, fault handling 55M -> 37M.
Results (easyos KVM, 3 runs): jq 55/57/58 ms, rg 23/20/21 ms, gzip 31/34/34 ms,
dash 195/198/201 ms (all status=0).

## Round 17: kernel user-word copy probe per page + wait-table reap

- kernel b47ca63: read_user_words/write_user_words probe the page tables once
  per page (cached physical page base) instead of once per byte; the 22-word
  TCB register read/write drops from 352 page-table walks to ~1 per page.
- linuxserver: reap_waiters indexes exited children by (parent_pid, pid) once
  and completes all matching waiters in a single sweep (O(procs^2) -> O(procs)).
Results (easyos KVM, 3 runs): jq 52/49/52 ms, rg 17/16/17 ms, gzip 29/40/40 ms,
dash 184/189/184 ms (all status=0).
ktest x86_64 KVM 783-785/785 PASS.

## Round 18: SYS_REPLY_RECV_REGS — register write-back folded into ReplyRecv

Kernel 71f4235 adds SYS_REPLY_RECV_REGS (26): one syscall writes the replied
task's TCB registers, replies to it, and blocks receiving the next
fault-endpoint message (L4 reply_and_wait + seL4 ReplyRecv; no shared page).
linuxserver uses it for every syscall and fault reply (fault path passes no
registers). Also fixed a reply_recv lost-wakeup bug: when a sender was already
queued, the replied caller (removed from the ready queue for the hand-off) was
never re-enqueued — exposed once multiple tasks shared the fault endpoint.

Results (easyos KVM, 3 runs): jq 54/54/50 ms, rg 20/16/18 ms, gzip 40/29/29 ms,
dash 188/188/188 ms (all status=0).
ktest x86_64 KVM 797/797 PASS (12 new rrregs_* checks); base-linux regress 7/7;
servers base-linux regressions 7/7.

## Round 19: lazy Frame objid + O(1) fmap slot cache

- Frame object ids are resolved lazily: a private page keeps objid 0 and never
  pays a CAP_OBJID invoke (the server-side refcount is only needed when a page
  is COW-shared by fork, where resolve_page_objid registers the parent ref and
  the child adds its own). jq's ~5000 Frame allocations drop ~5000 CAP_OBJID
  invokes.
- fmap_va's slot->VA cache is a flat Vec indexed by slot (O(1) hit) instead of
  a BTreeMap; the VA->owner map is consulted only on a miss.
- jq profile: pop_alloc 23M -> 19M cycles (retype 9M of that).
Results (easyos KVM, 3 runs): jq 54/49/61 (median ~54) / 48 in profile run,
rg 17/19/20 ms, gzip 36/27/41 ms, dash 183/194/184 ms (all status=0).

## Round 20: gwrite batch-populates missing pages (VSPACE_MAP_RANGE)

gwrite calls ensure_pages: the missing VMA-backed pages of the write range
are allocated and mapped in batches of up to 64 with VSPACE_MAP_RANGE (then
the data is copied page by page through FRAME_MAP views). This is the path
for a guest read() of a file into fresh anonymous memory (dash's 40x cat of
4 MiB into a new process heap): 40 x 1024 pages no longer cost one
VSPACE_MAP invoke each. (gread keeps the per-page path: its data is usually
already materialised.)
Results (easyos KVM, dash 40x cat): 160-189 ms (was 183-194 ms; ~10-15% less).
