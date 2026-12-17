//! Backend-agnostic syscall-trap abstraction.
//!
//! The translator has two ways to intercept a guest program's syscalls, but they
//! expose the same thing to the translation core:
//!
//! * **base-linux** (`backend::ptrace`): the guest is a native Linux process; a
//!   `PTRACE_SYSCALL` supervisor stops it at every syscall entry/exit, reads/writes
//!   its registers and memory, and either lets the syscall run or suppresses it.
//! * **easyos** (`backend::easyos`, future): the guest is an easyos task; the layer
//!   is its fault supervisor (`SET_SUPERVISOR` + `FAULT_INFO` + `TASK_RESUME`), and
//!   a trapped `int 0x80` is delivered as a fault the supervisor inspects.
//!
//! Everything above this trait — the syscall table, ABI translation, errno mapping —
//! is written once and reused by both backends.

#[allow(dead_code)] // `ret` is populated by future exit-side handlers.
/// The guest register subset a syscall trap needs (x86_64 Linux ABI).
#[derive(Clone, Copy, Default, Debug)]
pub struct Regs {
    /// Syscall number (rax at entry; the kernel's `orig_rax` slot).
    pub nr: u64,
    /// Args a0..a5. On Linux: rdi, rsi, rdx, r10, r8, r9. The 4th (index 3) differs
    /// per ABI (FreeBSD uses rcx, Linux uses r10) — see `arg4_alt`.
    pub a: [u64; 6],
    /// The 4th-arg candidate register that is *not* used by the host Linux ABI
    /// (x86_64: rcx = FreeBSD/other's arg3). Guests that pass arg4 in rcx read this.
    pub arg4_alt: u64,
    /// Return value register (rax).
    pub ret: u64,
    /// Guest stack pointer (for scratch path writes when re-rooting in passthrough).
    pub sp: u64,
    /// Guest instruction pointer (for diagnostics / context capture).
    pub rip: u64,
}

/// What the supervisor decides to do at a syscall boundary.
#[derive(Clone, Copy, Debug)]
pub enum Action {
    /// Let the guest's syscall execute unchanged (transparent passthrough).
    Pass,
    /// Rewrite the syscall's arg registers to these values, then let the guest's
    /// **own** kernel execute it. Needed when a translation only remaps an argument
    /// (e.g. a guest fd -> host fd) but the effect must happen in the guest's own
    /// address space (mmap of a file, which the supervisor cannot map for the guest).
    Rewrite([u64; 6]),
    /// Change the syscall *number* (and args) and let the guest's own kernel run it.
    /// Used to map a foreign syscall onto a different Linux syscall that must execute
    /// in the guest's context (e.g. FreeBSD sysarch(SET_FSBASE) -> arch_prctl(SET_FS),
    /// which only affects the calling task's %fs).
    Syscall(u64, [u64; 6]),
    /// Issue `nr`/`args` in the guest, then after it returns fill the mapped region
    /// with `len` bytes read from the supervisor's host fd `hfd` at offset `off`.
    /// This is how a file-backed mmap works when the guest has no fd for the file
    /// (translate mode): map anonymous in the guest, then poke the file bytes in.
    SyscallFill(u64, [u64; 6], i32, u64, u64),
    /// illumos MAP_ALIGN anonymous mmap: over-map `len`+`align` at addr=0, then trim to an
    /// `align`-aligned `len`-byte region (Linux has no MAP_ALIGN). Args: (len, prot, lflags, align).
    MmapAlign(u64, u64, u64, u64),
    /// illumos brk: run Linux brk(arg) but translate its return to illumos semantics.
    /// illumos `brk(0)` returns the current break; `brk(nva)` returns **0 on success**
    /// (or -1/errno on failure), unlike Linux which returns the new break. libc's
    /// `_sbrk_unlocked` does `test rax,rax; jne fail`, so a nonzero success return is
    /// misread as failure. The backend converts Linux's return at syscall-exit.
    BrkIllumos(u64),
    /// illumos mmapobj: map the ELF object in host fd `hfd` into the guest (one anonymous
    /// region spanning its vaddr range, filled from the file), write mmapobj_result_t[] at
    /// `res_ptr` and the entry count at `n_ptr`. Handled by the backend at syscall-exit.
    Mmapobj(i32, u64, u64),
    /// Like Syscall, but only the first `argc` argument registers are written; the
    /// rest are left untouched. Needed when translating a syscall whose target (e.g.
    /// arch_prctl) uses fewer args but the guest is still holding live values in the
    /// higher arg registers (NetBSD lwp_tramp keeps mp in R8 and g in R9 across the
    /// settls syscall).
    SyscallN(u64, usize, [u64; 6]),
    /// Suppress the guest's syscall and make it return `ret` instead (the
    /// supervisor already performed the translated effect).
    Return(u64),
    /// Terminate the guest: the program called a translated exit.
    Exit(i32),
    /// Set the guest's %fs base directly (the backend does PTRACE_SETREGS fs_base).
    /// Needed when a guest has no FS-setting syscall (e.g. openbsd), but its runtime
    /// (Go) stores g at -8(%fs) and needs a valid base.
    SetFs(u64),
    /// Create a thread: the backend issues Linux clone(flags, stack_top, ...) and, at
    /// the resulting PTRACE_EVENT_CLONE, sets the new thread's RIP=entry and RDI=arg so
    /// it starts at `entry(arg)` on the supplied stack with the given TLS. Used to map
    /// FreeBSD thr_new (which passes start_func/arg/stack/tls) onto Linux clone.
    ThreadCreate { entry: u64, arg: u64, stack_top: u64, tls: u64 },
    /// Like ThreadCreate but also sets RSP explicitly and R8/R9/R12 (NetBSD lwp_tramp
    /// reads mp=R8, g=R9, fn=R12). stack_top is ignored; rsp is used.
    ThreadCreateRegs { entry: u64, rsp: u64, r8: u64, r9: u64, r12: u64, tls: u64 },
    /// FreeBSD _umtx_op(addr, op, val, ...) cooperative user-space futex. The easyos
    /// backend maps WAIT to park-this-guest-thread (if *addr==val) or EAGAIN, and WAKE
    /// to unpark waiters on the same addr. op: _UMTX_OP_WAIT_UINT_PRIVATE(0xf),
    /// _UMTX_OP_WAKE_PRIVATE(0x10).
    Umtx(u64, u64, u64, u64),
    /// NetBSD getcontext(uc): fill ucontext gregs from the current registers. The
    /// backend knows the live regs; it writes them at the NetBSD/amd64 offsets.
    GetcontextFill(u64),
    /// execve(path, argv, envp): the backend replaces the current image with the ELF at
    /// `path`. easyos: spawn the target as a new guest task and kill the caller.
    Execve,
    /// fork(): the backend duplicates the guest address space into a new task, returns
    /// 0 in the child and the child tid in the parent.
    Fork,
}

/// A backend that can trap a guest's syscalls and run its loop.
pub trait Trap {
    /// Run until the guest exits; return its exit code. The backend calls `on_entry`
    /// and `on_exit` for every syscall and honours the returned [`Action`].
    fn run<F>(&mut self, on_entry: &mut F) -> i32
    where
        F: FnMut(&mut Self, &mut Regs) -> Action;

    /// Read `buf.len()` bytes of guest memory at `addr` (for translating pointer args
    /// like `write(fd, buf, len)`). Returns the number of bytes actually read.
    fn read_mem(&mut self, addr: u64, buf: &mut [u8]) -> usize;

    /// Write `buf` into guest memory at `addr`.
    fn write_mem(&mut self, addr: u64, buf: &[u8]) -> usize;
}

/// The translation loop shared by every backend.
///
/// The backend traps a syscall *entry*, hands us [`Regs`], and applies our
/// [`Action`]; it then traps the matching *exit* (skipped when we suppressed the
/// call). This function is the single place that decides `Pass` vs `Return` vs
/// `Exit`, so both backends behave identically.
#[allow(dead_code)] // backend convenience; main calls trap.run() directly.
pub fn drive<T, F>(trap: &mut T, mut on_entry: F) -> i32
where
    T: Trap,
    F: FnMut(&mut T, &mut Regs) -> Action,
{
    trap.run(&mut on_entry)
}
