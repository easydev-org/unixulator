//! DragonFlyBSD guest ABI (amd64).
//!
//! DragonFly — "B" guest, FreeBSD-4.x ancestry; syscall numbers have drifted from
//! modern FreeBSD. `verified() == false`: classic 4.4BSD-modelled numbers only; a
//! skeleton pending a real binary + the easyos backend.

use super::{GuestAbi, Op};

pub struct DragonFly;

#[allow(dead_code)]
mod n {
    pub const EXIT: u64 = 1; pub const SYSCALL_INDIRECT: u64 = 198; pub const SET_TLS_AREA: u64 = 472; pub const SYSCTL: u64 = 202; pub const UMTX_SLEEP: u64 = 469; pub const UMTX_WAKEUP: u64 = 470; pub const READ: u64 = 3; pub const WRITE: u64 = 4;
    pub const OPEN: u64 = 5; pub const CLOSE: u64 = 6; pub const LSEEK: u64 = 199;
    pub const FSTAT: u64 = 189; pub const FSTAT_NEW: u64 = 476; pub const FCNTL: u64 = 92; pub const IOCTL: u64 = 54;
    pub const DUP: u64 = 41; pub const DUP2: u64 = 90; pub const MMAP: u64 = 197;
    pub const MUNMAP: u64 = 73; pub const FTRUNCATE: u64 = 201; pub const FSYNC: u64 = 95;
    pub const GETDIRENTRIES: u64 = 272; pub const FSTATAT: u64 = 493; pub const OPENAT: u64 = 499;
    pub const CLOCK_GETTIME: u64 = 232; pub const GETRANDOM: u64 = 549; pub const LWP_CREATE: u64 = 495;
    pub const GETPID: u64 = 20; pub const GETPPID: u64 = 39;
    pub const GETUID: u64 = 24; pub const GETEUID: u64 = 25;
    pub const GETGID: u64 = 47; pub const GETEGID: u64 = 43;
    pub const MPROTECT: u64 = 74; pub const GETCWD: u64 = 326; pub const ISSETUGID: u64 = 253;
    pub const NOSYS: u64 = 0;
    pub const SIGPROCMASK: u64 = 340; pub const SIGACTION: u64 = 342;
    pub const GETRESUID: u64 = 360; pub const GETRESGID: u64 = 361;
}

impl GuestAbi for DragonFly {
    fn name(&self) -> &'static str { "dragonfly" }
    fn verified(&self) -> bool { false }
    fn op(&self, nr: u64) -> Option<Op> {
        Some(match nr {
            x if x == n::READ => Op::Read,
            x if x == n::WRITE => Op::Write,
            x if x == n::OPEN => Op::Open,
            x if x == n::OPENAT => Op::OpenAt,
            x if x == n::CLOSE => Op::Close,
            x if x == n::LSEEK => Op::Lseek,
            x if x == n::EXIT => Op::Exit,
            x if x == n::SYSCALL_INDIRECT => Op::IndirectSyscall,
            x if x == n::GETPID => Op::Getpid,
            x if x == n::GETPPID => Op::Getppid,
            x if x == n::GETUID => Op::Getuid,
            x if x == n::GETEUID => Op::Geteuid,
            x if x == n::GETGID => Op::Getgid,
            x if x == n::GETEGID => Op::Getegid,
            x if x == n::MPROTECT => Op::Mprotect,
            x if x == n::GETCWD => Op::Getcwd,
            x if x == n::ISSETUGID => Op::Getpid,
            x if x == n::SET_TLS_AREA => Op::SettlsInfo,
            x if x == n::SYSCTL => Op::Sysctl,
            x if x == n::UMTX_SLEEP => Op::UmtxSleep,
            x if x == n::UMTX_WAKEUP => Op::UmtxWake,
            x if x == n::FSTAT => Op::Fstat,
            x if x == n::FSTATAT => Op::Newfstatat,
            x if x == n::GETDIRENTRIES => Op::Getdents64,
            x if x == n::FTRUNCATE => Op::Ftruncate,
            x if x == n::FSYNC => Op::Fsync,
            x if x == n::FCNTL => Op::Fcntl,
            x if x == n::DUP => Op::Dup,
            x if x == n::DUP2 => Op::Dup2,
            x if x == n::IOCTL => Op::Ioctl,
            x if x == n::MMAP => Op::Mmap,
            x if x == n::MUNMAP => Op::Munmap,
            x if x == n::LWP_CREATE => Op::LwpCreateDf,
            x if x == n::CLOCK_GETTIME => Op::ClockGettime,
            x if x == n::GETRANDOM => Op::Getrandom,
            _ => return None,
        })
    }
}
