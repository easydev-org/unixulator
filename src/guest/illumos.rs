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
    pub const PREAD: u64 = 68; pub const SETFS_PRIV: u64 = 0x1000; pub const THREAD_PRIV: u64 = 0x1001;
    pub const WRITE: u64 = 4; pub const OPEN: u64 = 5; pub const CLOSE: u64 = 6;
    pub const LSEEK: u64 = 19; pub const FSTAT: u64 = 28; pub const FCNTL: u64 = 55;
    pub const IOCTL: u64 = 54; pub const DUP: u64 = 41; pub const DUP2: u64 = 90;
    pub const MMAP: u64 = 115; pub const MUNMAP: u64 = 117; pub const FTRUNCATE: u64 = 130;
    pub const FSYNC: u64 = 58; pub const OPENAT: u64 = 244; pub const FSTATAT: u64 = 244;
    pub const CLOCK_GETTIME: u64 = 243; pub const SYSTEMINFO: u64 = 139; pub const MEMCNTL: u64 = 131;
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
            x if x == n::MEMCNTL => Op::Mprotect,
            _ => return None,
        })
    }
}
