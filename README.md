# unixulator

Run **unmodified Linux ELF binaries** on easyos by trapping and translating their
syscalls — the FreeBSD `linuxulator` idea, but as a user-space supervisor over the
easyos runtime, with two interchangeable backends.

```
guest Linux ELF ──(exec)──▶ trapped at every syscall
                              │
                    ┌─────────▼──────────┐
                    │  translate (core)  │  linux_sysent[]-style table:
                    │  nr → handler      │  args read from guest mem,
                    │  errno/ABI fixups  │  effect performed, ret written back
                    └─────────┬──────────┘
                              │
              ┌───────────────┴────────────────┐
   base-linux backend                  easyos backend (future)
   ptrace: PTRACE_SYSCALL              fault supervisor:
   over a native Linux guest           SET_SUPERVISOR / FAULT_INFO / TASK_RESUME
```

The translation table is written **once** and reused by both backends. Only the
*trap mechanism* differs per environment.

## Two backends, two translation modes

Two **backends** (how syscalls are trapped):
- **base-linux** (`backend::ptrace`): on a Linux dev/CI host, the guest is a native
  process; a `PTRACE_SYSCALL` supervisor stops it at every syscall, reads its
  registers/memory, and acts. Developed first. Follows all threads
  (`PTRACE_O_TRACECLONE` + `waitpid(__WALL)`).
- **easyos** (planned, `backend::easyos`): on the easyos microkernel the layer is the
  guest task's fault supervisor; a trapped `int 0x80` arrives as a fault
  (`FAULT_INFO`) the supervisor inspects, then `TASK_RESUME`s. Same core, different
  trap. (The easyos microkernel implements `SET_SUPERVISOR`/`FAULT_INFO`/
  `TASK_RESUME`; the base-linux easyrt backend stubs them — which is why base-linux
  uses ptrace directly.)

Two **translation modes** (what the core does with each syscall):
- **native** (base-linux default): the guest is a real Linux process, so its fds,
  `mmap`, dynamic linker and clock are the kernel's own — nothing needs remapping in
  the guest's *other* address space. We only intercept `exit` to record the code and
  pass everything else through. **This runs any Linux binary the host can run —
  static or dynamic, python3, bash, git, perl, ...** It is the correct model for
  base-linux: a file fd a supervisor opens lives in the supervisor's process, so
  remapping it into a guest `mmap` is impossible; letting the guest use real fds
  avoids the problem entirely.
- **translate** (`--translate`, and the easyos backend): full fd-table + ABI
  emulation (`open`/`read`/`mmap`/`dup`/`fcntl`/`getdents`/…) because easyos has **no
  Linux kernel underneath** — every syscall must be served by the supervisor. This is
  the core that ports to the easyos fault-supervisor backend.

## Two backends, one verified on each side

- **base-linux (ptrace)** — the mature, fully-tested path (busybox/heavy/dynamic/
  toolchain/production all green). Runs any Linux binary natively.
- **easyos (microkernel supervisor)** — the target path. Verified end-to-end on a
  qemu+KVM boot of the easyos kernel with syscall delegation (kernel f1e1c1f):
  a supervisor spawned a Linux ABI binary, the kernel delegated its `syscall`s, the
  supervisor read `nr=1 (write)`/`nr=60 (exit)` via `SUP_GETREGS`, translated, and
  resumed via `SUP_SET_RET` — guest ran write→exit cleanly. See
  `src/backend/easyos.rs` for the exact syscall contract and the two remaining
  kernel gaps (guest-memory access for buffer syscalls; ELF must link ≥ 0x8000000000).

## Guests supported

The core translates **semantic ops** (read/write/open/mmap/...) and takes the mapping
from a per-guest `GuestAbi` table, so one engine serves many Unix guests — all of which
have their stable ABI at the syscall boundary (the "B" class; Windows/macOS do not).

| guest | status | notes |
|---|---|---|
| `linux` | **verified** (native: busybox/heavy/dynamic/toolchain/production green) | x86_64 + asm-generic |
| `freebsd` | table (amd64 numbers) | struct/errno fixups + runtime pending easyos backend |
| `netbsd` | table | + sysctl tree is the big extra |
| `openbsd` | skeleton | OpenBSD does not promise cross-release ABI |
| `dragonfly` | skeleton | FreeBSD-4.x ancestry, drifted numbers |
| `illumos` | skeleton | doors/STREAMS not modelled |
| `redox` | placeholder | numbers not transcribed; ~no binary ecosystem |
| `haiku` | placeholder | BeOS kits live above the syscall boundary |

Runtime proof: `tests/multi-os.sh` boots a freestanding binary for each guest and
translates its `write`/`exit` (Linux write=1/exit=60; 4.4BSD+SVR4 write=4/exit=1):
**MULTI_OS_PASS 7/7** across linux, freebsd, netbsd, openbsd, dragonfly, solaris,
illumos. `tests/go-apps.sh` runs real Go apps: **GO_APPS_PASS 4/4**. See FINDINGS.md
for why foreign-OS *Go* binaries need a matching host / easyos self-loader (a
runtime-startup ABI issue, not a syscall one).

`--list-guests` prints this live (with each guest's `verified` flag). Windows/macOS are
**not** guests here: their stable ABI is Win32 / libSystem+Mach, so they need
API-level reimplementation (Wine/Darling style), not syscall translation.

## Status


Working (base-linux / ptrace backend). Two test dimensions:

**Native mode — real dynamic programs** (`tests/dynamic.sh`, `tests/toolchain.sh`), the
strongest compat evidence (dynamic linker + shared-library mmap + full fd surface +
exec chains):

```
$ tests/dynamic.sh    → python3/bash/perl/git/coreutils/find + gunzip exec-chain +
                        shell-exec-script   DYNAMIC_PASS (12/12)
$ tests/toolchain.sh  → sed/awk/cut/sort/uniq/wc/head/tail/stat/du/cksum/od/gzip/
                        md5sum/sha256sum/tar/tr/tee/grep/cat   TOOLCHAIN_PASS (22/22)
```

**Translate mode — real static binaries** (`tests/busybox.sh`, `tests/heavy.sh`):

```
$ tests/busybox.sh   → busybox pass=22   BUSYBOX_STATIC_PASS
$ tests/heavy.sh     → c-sqlite, go-hello, go-goroutine, go-fileio, go-crypto,
                       go-mt-file, go-sqlite   HEAVY_STATIC_PASS
```


The busybox suite exercises the syscall mix a real program needs — `openat`,
`getdents64`, `fstat`/`newfstatat`, `readlinkat`, `clock_gettime`, `getrandom`,
`brk`, `read`/`write`/`lseek`/`close` — across `ls`/`cat`/`grep`/`find`/`md5sum`/
`readlink`/`date`/... All pass.

Heavier real static binaries, built by `tests/build-heavy.sh`:

```
$ tests/heavy.sh
[hv]   OK c-sqlite      (C static sqlite: transactions, file locks, pread/pwrite)
[hv]   OK go-hello      (Go, CGO_ENABLED=0)
[hv]   OK go-goroutine  (Go channels + goroutines -> clone/futex)
[hv]   OK go-fileio     (Go file I/O + json + regexp)
[hv]   OK go-crypto     (Go sha256 + prime sieve)
[hv]   OK go-mt-file    (Go goroutines doing per-thread file I/O)
[hv]   OK go-sqlite     (Go modernc.org/sqlite — pure-Go DB engine)
HEAVY_STATIC_PASS
```

`go-mt-file` and `go-goroutine` are the key multithreading proof: the supervisor
follows **all** cloned threads (`PTRACE_O_TRACECLONE` + `waitpid(__WALL)`), so each
thread's `openat` gets its own translated fd (not just the main thread's).

| guest syscall | translation |
|---|---|
| `openat` (0x101) | path read from guest memory; opened on the fs backend; guest gets a linuxulator-allocated fd mapped to the host fd |
| `read` (0x0) | reads the mapped host fd into a supervisor buffer, writes it into guest memory |
| `write` (0x1) | fd 1/2 → console; file fds → the mapped host fd. Arg read from guest memory; guest's call suppressed, ret faked to bytes written |
| `lseek` (0x8) | forwarded to the mapped host fd |
| `close` (0x3) | drops the fd map entry, closes the host fd |
| `getdents64` (0xd9) | directory read on the mapped host fd; result written into guest memory |
| `fstat` (0x5) / `newfstatat` (0x106) | performed on the mapped host fd (or AT_FDCWD) with a byte-identical x86_64 `struct stat` |
| `open` (0x2) / `openat` (0x101) | both translated (Go's os.Open uses `open(2)`, glibc uses `openat`) |
| `pread64` (0x11) / `pwrite64` (0x12) | positioned I/O on the host fd, buffer copied across guest memory |
| `fcntl` (0x48) | file locks (F_GETLK/F_SETLK/F_SETLKW) + flags on the host fd, `struct flock` copied |
| `ftruncate`/`fsync`/`fdatasync`/`flock`/`fchmod`/`fchown`/`fchdir` | re-issued on the host fd |
| `exit` / `exit_group` (0x3c / 0xe7) | guest terminated, exit code propagated |
| `brk`(0xc) / `mmap`(0x9) / `munmap`(0xb) | **passthrough by design** — the guest is a native process; its address space is the kernel's |
| `clock_gettime` (0xe4) / `getrandom` (0x13e) | **passthrough by design** — same clock/entropy as the host |
| everything else | transparent passthrough (guest call runs unchanged on the host kernel) |

`is_passthrough_by_design()` lists the memory/clock/entropy syscalls we deliberately
do **not** translate on base-linux (the guest's own address space and kernel clock
are already correct there). That list is the precise checklist of what the easyos
backend *must* implement instead, since on easyos those are not the host's.

File descriptors are translated, not passed through: the linuxulator keeps its own
guest-fd → host-fd map and hands guests small fd numbers. This is the seam the
easyos backend reuses (swap `FileSys` = host fds → easyrt `FsSession`).

Example (unmodified `hello`):

```
$ gcc -static -o hello hello.c        # ordinary Linux static ELF
$ linuxulator ./hello
hello from unmodified ELF
$ echo $?
0
```

## Build & run

```
cargo build --release
./target/release/unixulator <guest-elf> [args...]
```

Requires ptrace permission (`/proc/sys/kernel/yama/ptrace_scope` ≤ 1, or CAP_SYS_PTRACE).

## Layout

- `src/trap.rs` — the `Trap` trait (backend seam) + `Regs`/`Action`.
- `src/translate.rs` — the syscall table (`translate`) + `Console` sink. Backend-agnostic.
- `src/backend/ptrace.rs` — base-linux ptrace backend implementing `Trap`.
- `src/main.rs` — wiring: spawn guest under ptrace, drive the translation loop.

## Roadmap

- More syscalls: `read`, `openat`/`close`, `brk`/`mmap`/`munmap`, `clock_gettime`,
  `getrandom`, `rt_sigaction`, `futex`, `poll`/`epoll`.
- ABI fixups where Linux struct layouts differ from easyos (errno table, `stat`,
  `iovec`, `sockaddr`).
- `backend::easyos`: the same `translate` core driven by the microkernel's fault
  supervisor, so one source runs under both base-linux and kvm+easyos.
