//! OpenBSD guest ABI (amd64).
//!
//! OpenBSD — "B" guest (syscall boundary is the ABI). CAVEAT: OpenBSD deliberately
//! does NOT promise cross-release binary stability; syscall numbers and struct
//! layouts drift between releases. `verified() == false`. Numbers transcribed from
//! OpenBSD 7.x `syscalls.master` (via Go's zsysnum_openbsd_amd64.go).

use super::{GuestAbi, Op};

pub struct OpenBsd;

#[allow(dead_code)]
mod n {
    pub const EXIT: u64 = 1; pub const READ: u64 = 3; pub const WRITE: u64 = 4;
    pub const PREAD: u64 = 173; pub const FORK: u64 = 2; pub const ACCESS: u64 = 33; pub const EXECVE: u64 = 59; pub const SETFS_PRIV: u64 = 0x1000; pub const THREAD_PRIV: u64 = 0x1001; // unixulator-private: set %fs
    pub const OPEN: u64 = 5; pub const CLOSE: u64 = 6; pub const LSEEK: u64 = 199;
    pub const STAT: u64 = 38; pub const LSTAT: u64 = 40; pub const FSTAT: u64 = 53; pub const FCNTL: u64 = 92; pub const IOCTL: u64 = 54;
    pub const DUP: u64 = 41; pub const DUP2: u64 = 90; pub const MMAP: u64 = 197;
    pub const MUNMAP: u64 = 73; pub const FTRUNCATE: u64 = 201; pub const FSYNC: u64 = 95;
    pub const GETDENTS: u64 = 99; pub const FSTATAT: u64 = 42; pub const OPENAT: u64 = 321;
    pub const CLOCK_GETTIME: u64 = 87; pub const GETRANDOM: u64 = 7; pub const GETLOGIN: u64 = 49;
    pub const MPROTECT: u64 = 74;
    pub const GETPID: u64 = 20; pub const GETPPID: u64 = 39;
    pub const GETUID: u64 = 24; pub const GETEUID: u64 = 25;
    pub const GETGID: u64 = 47; pub const GETEGID: u64 = 43;
    pub const GETTHRID: u64 = 299; pub const SET_TCB: u64 = 329;
    pub const ISSETAUGID: u64 = 253; pub const GETCWD: u64 = 304;
    pub const SIGACTION: u64 = 46; pub const SIGPROCMASK: u64 = 48;
    pub const POLL: u64 = 252; pub const MIMMUTABLE: u64 = 119; pub const MIMMUTABLE2: u64 = 444; pub const NR159: u64 = 159; pub const NR108: u64 = 108;
}

impl GuestAbi for OpenBsd {
    fn name(&self) -> &'static str { "openbsd" }
    fn verified(&self) -> bool { false }
    fn op(&self, nr: u64) -> Option<Op> {
        Some(match nr {
            x if x == n::READ => Op::Read,
            x if x == n::WRITE => Op::Write,
            x if x == n::SETFS_PRIV => Op::SetFs,
            x if x == n::THREAD_PRIV => Op::ThreadCreatePriv,
            x if x == n::PREAD => Op::Pread64,
            x if x == n::OPEN => Op::Open,
            x if x == n::OPENAT => Op::OpenAt,
            x if x == n::CLOSE => Op::Close,
            x if x == n::LSEEK => Op::Lseek,
            x if x == n::EXIT => Op::Exit,
            x if x == n::FORK => Op::Fork,
            x if x == n::EXECVE => Op::Execve,
            x if x == n::ACCESS => Op::Access,
            x if x == n::STAT || x == n::LSTAT => Op::Stat,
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
            x if x == n::MPROTECT => Op::Mprotect,
            x if x == n::CLOCK_GETTIME => Op::ClockGettime,
            x if x == n::GETRANDOM => Op::Getrandom,
            x if x == n::GETLOGIN => Op::Getlogin,
            x if x == n::GETPID => Op::Getpid,
            x if x == n::GETPPID => Op::Getppid,
            x if x == n::GETUID => Op::Getuid,
            x if x == n::GETEUID => Op::Geteuid,
            x if x == n::GETGID => Op::Getgid,
            x if x == n::GETEGID => Op::Getegid,
            x if x == n::GETTHRID => Op::Getpid,
            x if x == n::SET_TCB => Op::SetFsTcb,
            x if x == n::ISSETAUGID => Op::Getpid, // issetugid -> nonzero (setuid-ish)
            x if x == n::GETCWD => Op::Getcwd,
            x if x == n::SIGACTION => Op::Sigaction,
            x if x == n::SIGPROCMASK => Op::Sigprocmask,
            x if x == n::MIMMUTABLE || x == n::MIMMUTABLE2 => Op::Sigaction, // mimmutable: accept (return 0)
            x if x == n::NR159 || x == n::NR108 => Op::Sigaction, // benign success
            _ => return None,
        })
    }
}
