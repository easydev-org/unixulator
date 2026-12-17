//! Multi-guest Unix ABI layer.
//!
//! The translation core (`translate`) is written against a small set of semantic
//! [`Op`]s (Read, Write, Open, ...), not against any one OS's syscall numbers. A
//! [`GuestAbi`] maps a guest's syscall number to an `Op`, plus the guest<->host
//! errno translation. Adding a new Unix guest = adding a `GuestAbi` impl (a table),
//! which is why one core serves Linux, *BSD, Solaris-family, etc.
//!
//! Only guests whose stable ABI is the **syscall boundary** are modelled here (the
//! "B" path). Windows (Win32 API) and macOS (libSystem+Mach) are NOT `GuestAbi`s —
//! they need API-level reimplementation (Wine/Darling style), a different project.

/// Backend-agnostic syscall operations the core knows how to translate.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Op {
    Read, Write, Close, Lseek,
    Open, OpenAt, Execve,
    Exit,
    /// fork(): duplicate the process (child returns 0, parent returns child pid).
    Fork, ExitGroup,
    Getdents64, Fstat, Newfstatat,
    Stat,
    /// access(path, mode): file accessibility check (mode X_OK etc.).
    Access,
    /// unlink(path): remove a file (translated to Linux unlinkat on the rerooted path).
    Unlink,
    /// getrlimit/setrlimit (resource limits; libthr/libc init needs these).
    Getrlimit, Setrlimit,
    /// illumos systeminfo(cmd, buf, len): return architecture/ISA strings.
    Systeminfo,
    Ftruncate, Fchmod, Fchown, Fchdir, Chdir, Fsync, Fdatasync, Flock, Fcntl,
    Pread64, Pwrite64,
    Dup, Dup2, Dup3,
    Ioctl, Sendfile, Poll, Ppoll,
    Mmap, Munmap, Brk,
    ClockGettime, Getrandom,
    /// FreeBSD sysarch (165): AMD64_SET_FSBASE etc. -> arch_prctl on Linux.
    Sysarch,
    /// Signal setup: sigaltstack / sigprocmask / sigaction. Structs differ per OS;
    /// the handler does a best-effort translation so a guest runtime can install
    /// handlers and continue.
    Sigaltstack, Sigprocmask, Sigaction,
    /// getpid/gettid-like identity calls (return the supervisor's is close enough for
    /// many guests; can be virtualised later).
    Getpid, Getppid, Getuid, Geteuid, Getgid, Getegid, Getlogin,
    /// setuid/setgid/setreuid/setregid/setegid: best-effort success (single-user guest).
    Setuid,
    /// mprotect(addr,len,prot): re-issue as Linux mprotect(10).
    Mprotect,
    /// getcwd(buf,len): fill with "/" and return it.
    Getcwd,
    /// illumos resolvepath(path, buf, bufsiz): copy the path into buf, return its length.
    Resolvepath,
    /// illumos mmapobj(fd, flags, results, &nresults, arg): map an ELF object's PT_LOADs.
    Mmapobj,
    /// illumos lwp_private(cmd, arg): cmd 0=SETPRIVATE(%fs=arg), 1=GETPRIVATE(return %fs).
    LwpPrivate,
    /// illumos lwp_mutex/cond ops: single-threaded => success no-op.
    LwpCondBroadcast,
    /// illumos schedctl(): returns a per-lwp page pointer, or (caddr_t)-1 on failure.
    /// We have no schedctl page, so return -1 (callers treat it as "not available").
    Schedctl,
    /// illumos getsetcontext(flag, arg): GETCONTEXT(0)/SETCONTEXT(1)/GETUSTACK(2)/
    /// SETUSTACK(3)/GETCONTEXT_EXTD(4). libc's main-thread init (libc_init) calls
    /// GETCONTEXT to learn the stack bounds + signal mask before curthread exists;
    /// failing it sends libc down an error path that calls ___errno with curthread==NULL.
    Getsetcontext,
    /// NetBSD getcontext(uc)/setcontext(uc) (sys 307/308): fill/no-op a ucontext.
    GetcontextN,
    /// illumos memcntl(addr,len,cmd,arg,...): best-effort success (no-op).
    Memcntl,
    /// illumos sysconfig(name): return a system-config scalar (phys pages, pagesize, ...).
    Sysconfig,
    /// OpenBSD __set_tcb(tcb): set %fs via arch_prctl(SET_FS).
    SetFsTcb,
    /// BSD `__syscall(nr, args...)` indirect gate: re-dispatch a[0] as the real nr.
    IndirectSyscall,
    /// FreeBSD thr_new (455): thread creation. Best-effort (see handler).
    ThrNew,
    /// NetBSD _lwp_setprivate(317): a0 = TLS pointer -> arch_prctl(SET_FS, a0).
    Settls,
    /// unixulator-private: set %fs base from a0 (for guests with no FS syscall).
    SetFs,
    /// unixulator-private: create a thread. a0=entry fn, a1=arg, a2=stack_top.
    /// Lets a guest with only libc pthread_create (no clone/thr_new) spawn real
    /// threads: the shim's pthread_create calls this.
    ThreadCreatePriv,
    /// NetBSD _lwp_create(309): ucontext* -> clone.
    LwpCreate,
    /// DragonFly lwp_create(495): lwpparams{start_func,arg,stack,...} -> clone.
    LwpCreateDf,
    /// DragonFly set_tls_area(which=0, tls_info* in a1): [info]=TLS base.
    SettlsInfo,
    /// Umtx sleep/wakeup (FreeBSD/DragonFly futex-like): a0=ptr a1=val.
    UmtxSleep, UmtxWake,
    /// NetBSD __sysctl (202): used by the runtime for ncpu/pagesize. Handled specially.
    Sysctl,
    /// FreeBSD _umtx_op (454): futex-like. Mapped to Linux futex where possible.
    Umtx,
    /// Recognised but intentionally passed through unchanged (e.g. anonymous mmap,
    /// address-space ops that are the native kernel's on base-linux).
    Passthrough,
}

/// A guest OS ABI: syscall-number -> [`Op`] mapping + errno translation.
pub trait GuestAbi {
    /// Human name ("linux", "freebsd", ...).
    fn name(&self) -> &'static str;
    /// Whether the numbers have been validated against real binaries/tests (vs. a
    /// best-effort table). The CLI prints this; tests gate on it.
    fn verified(&self) -> bool;
    /// Map a guest syscall number to a semantic op, or None (unknown -> passthrough).
    fn op(&self, nr: u64) -> Option<Op>;
    #[allow(dead_code)]
    /// Translate a host errno to the guest's errno (identity for most Unix-on-Linux).
    fn errno_host_to_guest(&self, host_errno: i64) -> i64 {
        host_errno
    }
}

#[allow(dead_code)]
pub mod linux;
#[allow(dead_code)]
pub mod freebsd;
#[allow(dead_code)]
pub mod netbsd;
#[allow(dead_code)]
pub mod openbsd;
#[allow(dead_code)]
pub mod dragonfly;
#[allow(dead_code)]
pub mod illumos;
#[allow(dead_code)]
pub mod redox;
#[allow(dead_code)]
pub mod haiku;

/// Every guest this build knows, by name.
pub fn all() -> &'static [&'static dyn GuestAbi] {
    &[
        &linux::Linux,
        &freebsd::FreeBsd,
        &netbsd::NetBsd,
        &openbsd::OpenBsd,
        &dragonfly::DragonFly,
        &illumos::Illumos,
        &redox::Redox,
        &haiku::Haiku,
    ]
}

/// Look up a guest by name (case-insensitive), defaulting to Linux.
pub fn by_name(name: &str) -> Option<&'static dyn GuestAbi> {
    // "solaris" and "illumos" are the same SVR4 ABI family — accept both.
    if name.eq_ignore_ascii_case("solaris") { return Some(&illumos::Illumos); }
    all().iter().copied().find(|g| g.name().eq_ignore_ascii_case(name))
}
