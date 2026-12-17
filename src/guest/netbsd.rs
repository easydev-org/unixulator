//! NetBSD guest ABI (amd64 syscall numbers from sys/sys/syscall.h).
//!
//! NetBSD — "B" guest (syscall boundary is the stable ABI). `verified() == false`:
//! numbers transcribed from sys/syscall.h; struct/errno fixups + runtime pending the
//! easyos supervisor backend (easy-os-kernel#4).

use super::{GuestAbi, Op};

pub struct NetBsd;

#[allow(dead_code)]
mod n {
    pub const EXIT: u64 = 1; pub const SETPRIVATE: u64 = 317; pub const LWP_CREATE: u64 = 309; pub const SYSCTL: u64 = 202; pub const READ: u64 = 3; pub const WRITE: u64 = 4;
    pub const OPEN: u64 = 5; pub const CLOSE: u64 = 6; pub const LSEEK: u64 = 199;
    pub const FSTAT: u64 = 440; pub const PREAD: u64 = 173; pub const PWRITE: u64 = 174;
    pub const DUP: u64 = 41; pub const DUP2: u64 = 90; pub const FCNTL: u64 = 92;
    pub const IOCTL: u64 = 54; pub const FSYNC: u64 = 95; pub const FTRUNCATE: u64 = 201;
    pub const GETDENTS: u64 = 390; pub const FSTATAT: u64 = 466; pub const OPENAT: u64 = 468;
    pub const MMAP: u64 = 197; pub const MUNMAP: u64 = 73; pub const BREAK: u64 = 17;
    pub const CLOCK_GETTIME: u64 = 427; // __clock_gettime50 (Go runtime uses this)
    pub const GETRANDOM: u64 = 399;
    pub const FCHMOD: u64 = 124; pub const FCHOWN: u64 = 123; pub const FCHDIR: u64 = 176;
    pub const GETPID: u64 = 20; pub const GETPPID: u64 = 39;
    pub const GETUID: u64 = 24; pub const GETEUID: u64 = 25;
    pub const GETGID: u64 = 47; pub const GETEGID: u64 = 43;
    pub const GETCONTEXT: u64 = 307; pub const SETCONTEXT: u64 = 308; pub const SIGPROCMASK14: u64 = 293; pub const SIGALTSTACK14: u64 = 281; pub const SIGACTION_SIGTRAMP: u64 = 340;
    pub const MPROTECT: u64 = 74; pub const GETCWD: u64 = 296; pub const ISSETUGID: u64 = 305;
}

impl GuestAbi for NetBsd {
    fn name(&self) -> &'static str { "netbsd" }
    fn verified(&self) -> bool { false }
    fn op(&self, nr: u64) -> Option<Op> {
        Some(match nr {
            x if x == n::READ => Op::Read,
            x if x == n::WRITE => Op::Write,
            x if x == n::OPEN => Op::Open,
            x if x == n::OPENAT => Op::OpenAt,
            x if x == n::CLOSE => Op::Close,
            x if x == n::LSEEK => Op::Lseek,
            x if x == n::PREAD => Op::Pread64,
            x if x == n::PWRITE => Op::Pwrite64,
            x if x == n::EXIT => Op::Exit,
            x if x == n::SETPRIVATE => Op::Settls,
            x if x == n::LWP_CREATE => Op::LwpCreate,
            x if x == n::SYSCTL => Op::Sysctl,
            x if x == n::FSTAT => Op::Fstat,
            x if x == n::FSTATAT => Op::Newfstatat,
            x if x == n::GETDENTS => Op::Getdents64,
            x if x == n::FTRUNCATE => Op::Ftruncate,
            x if x == n::FSYNC => Op::Fsync,
            x if x == n::FCNTL => Op::Fcntl,
            x if x == n::DUP => Op::Dup,
            x if x == n::DUP2 => Op::Dup2,
            x if x == n::IOCTL => Op::Ioctl,
            x if x == n::MMAP => Op::Mmap,
            x if x == n::MUNMAP => Op::Munmap,
            x if x == n::BREAK => Op::Brk,
            x if x == n::CLOCK_GETTIME => Op::ClockGettime,
            x if x == n::GETRANDOM => Op::Getrandom,
            x if x == n::FCHMOD => Op::Fchmod,
            x if x == n::FCHOWN => Op::Fchown,
            x if x == n::FCHDIR => Op::Fchdir,
            x if x == n::GETPID => Op::Getpid,
            x if x == n::GETPPID => Op::Getppid,
            x if x == n::GETUID => Op::Getuid,
            x if x == n::GETEUID => Op::Geteuid,
            x if x == n::GETGID => Op::Getgid,
            x if x == n::GETEGID => Op::Getegid,
            x if x == n::MPROTECT => Op::Mprotect,
            x if x == n::SIGPROCMASK14 => Op::Sigprocmask,
            x if x == n::GETCONTEXT => Op::GetcontextN,
            x if x == n::SETCONTEXT => Op::GetcontextN,
            x if x == n::SIGALTSTACK14 => Op::Sigaltstack,
            x if x == n::SIGACTION_SIGTRAMP => Op::Sigaction,
            x if x == n::GETCWD => Op::Getcwd,
            x if x == n::ISSETUGID => Op::Getpid,
            _ => return None,
        })
    }
}
