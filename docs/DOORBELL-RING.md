# Doorbell ring: design for low-latency stateful syscalls on easyos

Status: design draft (not implemented).

## Problem

Every stateful Linux syscall from a guest currently costs a full trap → server →
resume round trip (~1.5–2.5 µs on KVM, ~2.8 µs / syscall in bench.c on kernel
`8f7c671`, ~1.8 µs on base-linux). The trap path is:

```
guest user code
  syscall -> easyos kernel (trap 0x80)
  kernel writes trap-frame page, parks task, signals handler notification
  scheduler switches to linuxserver (ring 3 server)
  server reads trap frame, handles the Linux syscall, writes result,
  TCB_RESUME_WAIT -> kernel switches back to guest
```

With CPU running at native speed (bench `cpu` phase == native 355 ms), all the
remaining gap on rg (openat/stat/read) and dash (fork/exec/wait/read/write) is
this round trip. fastlib/vDSO only removes *stateless* calls (getpid, uname,
clock_gettime, ...).

## Idea

Put a shared ring buffer in a page mapped into both the guest and linuxserver,
plus one Notification as the doorbell. The guest's **syscall wrapper library**
(LD_PRELOAD fastlib, which already overrides libc symbols) submits a request
through the ring and burns a few cycles waiting for the server's reply in the
same cache line — no kernel trap, no task switch, no trap-frame page. Blocking
calls (read on a pipe, wait4, futex, ...) either fall back to the normal trap
path or use the notification to sleep.

This does not move Linux semantics into the kernel: the kernel only provides a
shared Frame (or SharedPage) and a Notification (already in the ABI). Policy and
protocol stay in user space, in linuxserver + the guest-side fastlib.

## Topology (requires SMP)

easyos now brings up SMP on all three architectures (kernel `c77b01d`,
`TCB_SET_AFFINITY(65)`, `TCB_CPU_COUNT(66)`, `TCB_CORE_ID(67)`; easyrt
`b5b0628` exposes `set_affinity`/`cpu_count`/`core_id`).

- linuxserver pins itself to core 0 (`set_affinity(self_tid, 0)`).
- Guest tasks stay pooled / pinned to core 1 (`set_affinity(tid, 1)` in
  `start_proc`/`do_fork`) when `cpu_count() > 1`.
- The server runs a loop: poll the ring (with `spin_loop`/pause), handle a
  request, write the reply, loop. When idle for a while it can `wait_notify` on
  the normal handler notification or sleep; the doorbell notification wakes it.
- On a single-core VM (`-smp 1`) the ring cannot run concurrently: the guest
  must trap/yield so the server can poll. The ring is therefore compiled in but
  only enabled when `cpu_count() > 1`; on 1 core the fastlib falls back to the
  existing `syscall` instruction (or the server's poll loop only runs when
  woken).

## Shared memory layout

One 4 KiB page (kernel `OBJ_CREATE(SharedPage)` + `TCB_MAP_INTO`, or a normal
Frame mapped into the guest at a fixed VA, e.g. `RING_VA = 0x7f00_0000_2000`,
right after the vDSO and EASYINFO pages), filled by linuxserver in
`map_info_page`-style helper. Only the guest writes requests; only the server
writes replies. Sequence numbers avoid atomics on the guest side where
possible.

```
struct RingPage {
    u32 magic;          // 0x52494e47 "RING"
    u32 version;        // 1
    u32 nslots;         // number of request slots (e.g. 16)
    u32 server_core;    // core the server polls on (informational)
    u32 guest_affinity; // core a guest should pin to
    u32 flags;          // bit0: ring enabled, bit1: server idle
    u32 _pad[2];
    struct Slot slots[N];  // each slot fits one cache line (64 B)
};

struct Slot {
    u32 seq;        // guest: request sequence (odd = request pending)
    u32 op;         // linux syscall number
    u32 nr_args;    // 0..6
    u32 status;     // 0 = ok, -errno (or special big: "needs trap")
    i64 ret;        // syscall return value
    u64 args[3];    // first 3 arguments; args 3..5 follow if needed (two lines per slot)
};
```

To keep a slot within one cache line while carrying 6 args + ret, use two
cache lines per slot (128 B) and let the guest write its request line, then
bump `seq` (release store) — server reads seq, copies args out, runs the
syscall handler, writes ret/status in the reply line, bumps a reply sequence;
guest spins on the reply sequence.

Memory ordering: x86 TSO makes store-store ordering natural; on aarch64/riscv
use `dmb ish` / `fence rw,rw` before the seq store and after the seq load
(fastlib is per-arch anyway; today easyos guest is x86_64).

## Protocol

Guest side (`fastlib.so`, new `doorbell.c` compiled into it):

```
static long db_syscall(long nr, long a0..a5) {
    if (!ring_enabled) return raw_syscall6(nr, a0..a5);
    slot = &ring->slots[tid % N];          // one slot per thread (tid from EASYINFO)
    // fill args, set op, nr_args
    slot->seq = my_seq * 2 + 1;            // release
    // wake the server if it may be idle:
    if (ring->flags & SERVER_IDLE) notify(doorbell_notif);
    // spin for reply (bounded, e.g. ~50k pauses), then fall back to trap path
    while (slot->reply_seq != my_seq) {
        if (++spin > LIMIT) { /* timeout: fall back to raw syscall */ }
    }
    ret = slot->ret;
    ...
}
```

Server side (main loop, before the normal trap scan):

```
loop {
    // 1) poll the ring for pending requests (cheap: N * 1 cache line)
    for slot in ring.slots { if slot.seq != last_seen { handle; reply; } }
    // 2) process parked traps as today (notify_try / task_state scan)
    // 3) if nothing to do: wait_notify(notif) with a short spin
}
```

Handled in the ring (non-blocking, no kernel object in the way):
- `read`/`write` on regular rootfs files and `/dev/null`, `close`, `openat`
  (rootfs lookup), `fstat`/`stat`/`access`, `brk`, `mmap`/`munmap`/`mprotect`
  metadata (faulting still goes through the trap path — that is fine, pages are
  materialised lazily), `gettimeofday`/`clock_gettime` (vDSO already covers),
  `getpid` family (EASYINFO already covers), `uname`, `getrlimit`, `sched_yield`.

Falls back to the trap path (raw `syscall`) when:
- the request would block: `read` from a pipe/console with no data, `wait4` with
  no exited child, `futex` wait, `clone`/`fork`, `execve`, `pipe`, `poll`;
- the syscall mutates process-wide state that the server loop must sequence
  (fork/exec/wait4/exit) — keep those on the trap path initially;
- guest and server are on the same core (`cpu_count() == 1`);
- the ring is full or the server does not reply within the spin budget.

Blocking fast path idea (phase 2): for `read` on stdin / `wait4` the guest can
set the `block` bit in the slot, ring the notification, and `wait_notify` on its
own doorbell notification; the server completes the request later and rings the
guest's notification. That replaces the trap-frame park with the same
notification machinery, still without a kernel syscall trap.

## Mapping and capability setup

- Server creates the ring page (one Frame or SharedPage) at startup, fills the
  header, maps it into every guest VSpace at `RING_VA = 0x7f00_0000_2000`
  read-write (an ordinary `vspace_map_rights` in `map_info_page` path; the page
  is shared, so the same Frame slot in the guest's `Proc.pages` with a large
  refcount is simplest on easyos; on base-linux the ring is not used).
- Doorbell: one Notification created by the server; for SMP the server polls
  the ring (no notification needed in the hot path); the notification is only
  used for the idle wake-up and optional blocking requests. The guest gets the
  notification cap via `TCB_MAP_INTO`? No: Notification caps cannot be mapped;
  instead the guest only needs `ring.flags` and a place to store the cap index
  if blocking is used — phase 2 can hand the notification slot/objid through the
  EASYINFO page and use `SYS_NOTIFY` with the capability slot. Initially:
  polling only, no guest notification needed.
- fastlib reads the ring header at startup; if `magic != "RING"` or `flags`
  has no ENABLED bit, it falls back to the raw `syscall` instruction (identical
  behaviour to today).

## Why this is safe / within the microkernel model

- Kernel mechanism used: one shared Frame mapped into both address spaces (or
  SharedPage + MAP_INTO) + existing Notification + TCB affinity. No new kernel
  ABI is needed; no Linux syscall semantics enter the kernel.
- The guest cannot corrupt the server: the server validates every request field
  (op in range, args bounded, memory ranges checked) exactly as it validates a
  trap-frame request today; a malformed slot is answered with `-EINVAL` and/or
  the guest falls back to the trap path.
- Robustness: if the server crashes/stops polling, the guest's spin budget
  expires and it falls back to `syscall` (normal trap path), so the guest
  cannot hang in the ring. Conversely the server never blocks on the ring: it
  polls and also services trap-frame events.

## Expected gains

- ring syscall: ~150–400 ns (cache-line handoff on two cores + handler work)
  vs ~1.8–2.8 µs trap path — 4–10× cheaper per syscall.
- bench.c: syscall/write phases drop from 245/109 ms toward native-level
  (mostly handler work); `file` phase (1500 open/read/close) drops similarly.
- rg: openat/stat/read are ring-eligible; rg should drop from 120 ms toward
  the 20–40 ms range.
- dash: read/write of `cat` + many fork/exec/wait remain trap-based in phase 1,
  so gains are smaller until blocking requests and fork/exec are moved (phase 2).

## Risks / open questions

- `-smp 1` (current KVM test config) cannot use the ring: need `-smp 2` in the
  benchmark, and the pod has 4 CPUs so this is fine.
- The kernel's per-VM TLB shootdown/scheduler on 2 cores needs to be stable for
  the server's spin loop (ktest has SMP tests; we measured `-smp 2` dash 1376 ms
  vs `-smp 1` 1445 ms earlier, so SMP works).
- Guest libc wrappers: glibc's `syscall` symbol is used for direct syscalls,
  but most I/O goes through libc's own internal `syscall` instructions inside
  read/write/openat, not through PLT calls. LD_PRELOAD *can* override the
  exported `read`, `write`, `openat`, `fstat`, etc. symbols, which is how
  fastlib already overrides `getpid` etc.; internal calls inside libc to other
  exported functions are usually resolved through the PLT in Debian glibc
  (verify per function), so preloading `read`/`write`/`openat`/`close`/`fstat`
  should cover the dash/rg hot paths.
- Ring capacity vs multiple processes: one slot per (pid, tid) pair, or a
  shared ring with per-thread slots indexed by tid (EASYINFO has tid). N=16–32
  slots is plenty for a single-core guest.
- Memory ordering on non-x86 arches for future support.

## Implementation steps

1. Ring header/protocol header file shared by linuxserver and fastlib (a small
   C header `doorbell.h` + Rust constants).
2. linuxserver: allocate the ring Frame, map at `RING_VA` in `map_info_page`
   path, fill header, poll loop (when `cpu_count() > 1`), handler dispatch
   reusing `do_syscall` for the eligible ops, benchmark harness `-smp 2`.
3. fastlib: `doorbell.c` with `read`, `write`, `openat`, `open`, `close`,
   `fstat`, `stat`, `access`, `brk`, `munmap` overrides that call the ring and
   fall back to raw syscalls on any failure; verify with `dash`, `cat`, `jq`,
   `rg`.
4. Measure: bench.c (syscall/write/file), real workloads, and verify correctness
   (`fail=0`, checksums, status=0).
