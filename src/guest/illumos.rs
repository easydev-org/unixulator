//! illumos / Solaris guest ABI (x86_64, SVR4-derived).
//!
//! illumos/Solaris — "B" guest in principle (syscall boundary is the ABI), but the
//! hard parts (doors, STREAMS, kstat, /proc binary structs) are NOT simple syscalls
//! and are not modelled here. `verified() == false`: only the classic SVR4 syscalls
//! are transcribed as a skeleton. Real illumos binaries depend heavily on doors/
//! STREAMS, so translate mode would need a large control-plane reimplementation.

use super::{GuestAbi, Op};

pub struct Illumos;

#[allow(dead_code)]
mod n {
    pub const EXIT: u64 = 1; pub const FORK: u64 = 2; pub const READ: u64 = 3;
    pub const PREAD: u64 = 173; pub const SETFS_PRIV: u64 = 0x1000; pub const THREAD_PRIV: u64 = 0x1001;
    pub const WRITE: u64 = 4; pub const OPEN: u64 = 5; pub const CLOSE: u64 = 6;
    pub const LSEEK: u64 = 19; pub const FSTAT: u64 = 28; pub const FCNTL: u64 = 62;
    pub const IOCTL: u64 = 54; pub const DUP: u64 = 41; pub const DUP2: u64 = 90;
    pub const MMAP: u64 = 115; pub const MUNMAP: u64 = 117; pub const FTRUNCATE: u64 = 130;
    pub const FSYNC: u64 = 58; pub const OPENAT: u64 = 68; pub const FSTATAT: u64 = 66;
    pub const CLOCK_GETTIME: u64 = 191; pub const SYSCONFIG: u64 = 137; pub const SYSTEMINFO: u64 = 139; pub const MEMCNTL: u64 = 131;
    pub const STAT: u64 = 18; pub const LSTAT: u64 = 88; pub const GETPID: u64 = 20; pub const GETUID: u64 = 24; pub const SETUID: u64 = 23; pub const SETEGID: u64 = 136; pub const SETREUID: u64 = 202; pub const SETREGID: u64 = 203;
    pub const GETGID: u64 = 47; pub const GETDENTS: u64 = 81; pub const READLINK: u64 = 90;
    pub const GETRANDOM: u64 = 126; pub const GETCWD: u64 = 229; pub const RESOLVEPATH: u64 = 209; pub const MMAPOBJ: u64 = 127; pub const LWP_PRIVATE: u64 = 166;
    pub const SCHEDCTL: u64 = 206;
    pub const GETSETCONTEXT: u64 = 100;
    pub const GETRLIMIT: u64 = 129;
    pub const SIGPROCMASK: u64 = 95; pub const SIGACTION: u64 = 98; pub const UNAME: u64 = 135;
    pub const PWRITE: u64 = 174; pub const MPROTECT: u64 = 116;
    pub const BRK: u64 = 17; pub const UNLINK: u64 = 10; pub const CHDIR: u64 = 12; pub const LWP_COND_BROADCAST: u64 = 172;
    pub const LWP_COND_SIGNAL: u64 = 171; pub const LWP_MUTEX_UNLOCK: u64 = 168;
    pub const LWP_MUTEX_LOCK: u64 = 169; pub const LWP_MUTEX_TRYLOCK: u64 = 170;
    pub const LWP_SELF: u64 = 164; pub const LWP_SIGMASK: u64 = 165;
    pub const LWP_COND_WAIT: u64 = 174; pub const SIGPROCMASK2: u64 = 95;
}

impl GuestAbi for Illumos {
    fn name(&self) -> &'static str { "illumos" }
    fn verified(&self) -> bool { false }
    fn op(&self, nr: u64) -> Option<Op> {
        Some(match nr {
            x if x == n::READ => Op::Read,
            x if x == n::PREAD => Op::Pread64,
            x if x == n::SETFS_PRIV => Op::SetFs,
            x if x == n::THREAD_PRIV => Op::ThreadCreatePriv,
            x if x == n::WRITE => Op::Write,
            x if x == n::OPEN => Op::Open,
            x if x == n::OPENAT => Op::OpenAt,
            x if x == n::CLOSE => Op::Close,
            x if x == n::LSEEK => Op::Lseek,
            x if x == n::EXIT => Op::Exit,
            x if x == n::FSTAT => Op::Fstat,
            x if x == n::FSTATAT => Op::Newfstatat,
            x if x == n::FTRUNCATE => Op::Ftruncate,
            x if x == n::FSYNC => Op::Fsync,
            x if x == n::FCNTL => Op::Fcntl,
            x if x == n::DUP => Op::Dup,
            x if x == n::DUP2 => Op::Dup2,
            x if x == n::IOCTL => Op::Ioctl,
            x if x == n::MMAP => Op::Mmap,
            x if x == n::MUNMAP => Op::Munmap,
            x if x == n::CLOCK_GETTIME => Op::ClockGettime,
            x if x == n::SYSTEMINFO => Op::Systeminfo,
            x if x == n::SYSCONFIG => Op::Sysconfig,
            x if x == n::MEMCNTL => Op::Memcntl,
            x if x == n::RESOLVEPATH => Op::Resolvepath,
            x if x == n::MMAPOBJ => Op::Mmapobj,
            x if x == n::LWP_PRIVATE => Op::LwpPrivate,
            x if x == n::MPROTECT => Op::Mprotect,
            x if x == n::STAT => Op::Stat,
            x if x == n::LSTAT => Op::Stat,
            x if x == n::GETPID => Op::Getpid,
            x if x == n::GETGID => Op::Getgid,
            x if x == n::GETUID => Op::Getuid,
            x if x == n::SETUID || x == n::SETEGID || x == n::SETREUID || x == n::SETREGID => Op::Setuid,
            x if x == n::GETDENTS => Op::Getdents64,
            x if x == n::PWRITE => Op::Pwrite64,
            x if x == n::BRK => Op::Brk,
            x if x == n::UNLINK => Op::Unlink,
            x if x == n::CHDIR => Op::Chdir,
            x if x == n::LWP_COND_BROADCAST => Op::LwpCondBroadcast,
            x if x == n::SCHEDCTL => Op::Schedctl,
            x if x == n::GETSETCONTEXT => Op::Getsetcontext,
            x if x == n::GETRLIMIT => Op::Getrlimit,
            x if x == n::LWP_COND_SIGNAL => Op::LwpCondBroadcast,
            x if x == n::LWP_MUTEX_UNLOCK => Op::LwpCondBroadcast,
            x if x == n::LWP_MUTEX_LOCK => Op::LwpCondBroadcast,
            x if x == n::LWP_MUTEX_TRYLOCK => Op::LwpCondBroadcast,
            x if x == n::LWP_SELF => Op::Getpid,
            x if x == n::GETRANDOM => Op::Getrandom,
            x if x == n::GETCWD => Op::Getcwd,
            x if x == n::SIGPROCMASK => Op::Sigprocmask,
            x if x == n::SIGACTION => Op::Sigaction,
            _ => return None,
        })
    }
}
