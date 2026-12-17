//! Linux guest ABI (x86_64 syscall numbers; aarch64/riscv use the asm-generic table).
//!
//! This is the fully-implemented, fully-tested guest (the original unixulator core).

use super::{GuestAbi, Op};

pub struct Linux;

#[cfg(target_arch = "x86_64")]
#[allow(dead_code)]
mod n {
    pub const READ: u64 = 0; pub const WRITE: u64 = 1; pub const CLOSE: u64 = 3;
    pub const LSEEK: u64 = 8; pub const EXIT: u64 = 60; pub const EXIT_GROUP: u64 = 231;
    pub const OPEN: u64 = 2; pub const EXECVE: u64 = 59; pub const OPENAT: u64 = 257; pub const GETDENTS64: u64 = 217;
    pub const STAT: u64 = 4; pub const LSTAT: u64 = 6; pub const NEWFSTATAT: u64 = 262; pub const FSTAT: u64 = 5; pub const FTRUNCATE: u64 = 77;
    pub const FCHMOD: u64 = 91; pub const FCHOWN: u64 = 93; pub const FCHDIR: u64 = 81; pub const CHDIR: u64 = 80;
    pub const FSYNC: u64 = 74; pub const FDATASYNC: u64 = 75; pub const FLOCK: u64 = 73;
    pub const FCNTL: u64 = 72; pub const PREAD64: u64 = 17; pub const PWRITE64: u64 = 18;
    pub const DUP: u64 = 32; pub const DUP2: u64 = 33; pub const DUP3: u64 = 292;
    pub const IOCTL: u64 = 16; pub const SENDFILE: u64 = 40; pub const POLL: u64 = 7;
    pub const PPOLL: u64 = 271; pub const MMAP: u64 = 9; pub const MUNMAP: u64 = 11;
    pub const BRK: u64 = 12; pub const CLOCK_GETTIME: u64 = 228; pub const GETRANDOM: u64 = 318;
}

#[cfg(any(target_arch = "aarch64", target_arch = "riscv64"))]
#[allow(dead_code)]
mod n {
    pub const READ: u64 = 63; pub const WRITE: u64 = 64; pub const CLOSE: u64 = 57;
    pub const LSEEK: u64 = 62; pub const EXIT: u64 = 93; pub const EXIT_GROUP: u64 = 94;
    pub const OPEN: u64 = u64::MAX; pub const OPENAT: u64 = 56; pub const GETDENTS64: u64 = 61;
    pub const NEWFSTATAT: u64 = 79; pub const FSTAT: u64 = 80; pub const FTRUNCATE: u64 = 46;
    pub const FCHMOD: u64 = 52; pub const FCHOWN: u64 = 55; pub const FCHDIR: u64 = 50;
    pub const FSYNC: u64 = 82; pub const FDATASYNC: u64 = 83; pub const FLOCK: u64 = 32;
    pub const FCNTL: u64 = 25; pub const PREAD64: u64 = 67; pub const PWRITE64: u64 = 68;
    pub const DUP: u64 = 23; pub const DUP2: u64 = u64::MAX; pub const DUP3: u64 = 24;
    pub const IOCTL: u64 = 29; pub const SENDFILE: u64 = 71; pub const POLL: u64 = u64::MAX;
    pub const PPOLL: u64 = 73; pub const MMAP: u64 = 222; pub const MUNMAP: u64 = 215;
    pub const BRK: u64 = 214; pub const CLOCK_GETTIME: u64 = 113; pub const GETRANDOM: u64 = 278;
}

impl GuestAbi for Linux {
    fn name(&self) -> &'static str { "linux" }
    fn verified(&self) -> bool { true }
    fn op(&self, nr: u64) -> Option<Op> {
        Some(match nr {
            x if x == n::READ => Op::Read,
            x if x == n::WRITE => Op::Write,
            x if x == n::CLOSE => Op::Close,
            x if x == n::LSEEK => Op::Lseek,
            x if x == n::EXIT => Op::Exit,
            x if x == n::EXIT_GROUP => Op::ExitGroup,
            x if x == n::OPEN => Op::Open,
            x if x == n::OPENAT => Op::OpenAt,
            x if x == n::EXECVE => Op::Execve,
            x if x == n::GETDENTS64 => Op::Getdents64,
            x if x == n::STAT => Op::Stat,
            x if x == n::LSTAT => Op::Stat,
            x if x == n::NEWFSTATAT => Op::Newfstatat,
            x if x == n::FSTAT => Op::Fstat,
            x if x == n::FTRUNCATE => Op::Ftruncate,
            x if x == n::FCHMOD => Op::Fchmod,
            x if x == n::FCHOWN => Op::Fchown,
            x if x == n::FCHDIR => Op::Fchdir,
            x if x == n::CHDIR => Op::Chdir,
            x if x == n::FSYNC => Op::Fsync,
            x if x == n::FDATASYNC => Op::Fdatasync,
            x if x == n::FLOCK => Op::Flock,
            x if x == n::FCNTL => Op::Fcntl,
            x if x == n::PREAD64 => Op::Pread64,
            x if x == n::PWRITE64 => Op::Pwrite64,
            x if x == n::DUP => Op::Dup,
            x if x == n::DUP2 => Op::Dup2,
            x if x == n::DUP3 => Op::Dup3,
            x if x == n::IOCTL => Op::Ioctl,
            x if x == n::SENDFILE => Op::Sendfile,
            x if x == n::POLL => Op::Poll,
            x if x == n::PPOLL => Op::Ppoll,
            x if x == n::MMAP => Op::Mmap,
            x if x == n::MUNMAP => Op::Munmap,
            x if x == n::BRK => Op::Brk,
            x if x == n::CLOCK_GETTIME => Op::ClockGettime,
            x if x == n::GETRANDOM => Op::Getrandom,
            _ => return None,
        })
    }
}
