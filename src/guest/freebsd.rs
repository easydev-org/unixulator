//! FreeBSD guest ABI (amd64 syscall numbers from sys/sys/syscall.h).
//!
//! FreeBSD's stable ABI is the syscall boundary (ELF + syscall numbers), exactly like
//! Linux — so it is a "B" guest. The core already had a (now renamed) linuxulator;
//! FreeBSD reuses it with this table. `verified() == false`: numbers are transcribed
//! from sys/syscall.h, but no FreeBSD binary has been run through translate mode yet
//! (that needs the easyos supervisor backend, easy-os-kernel#4).
//!
//! Note FreeBSD's flag/struct differences (e.g. `struct stat`, open flags) still need
//! ABI fixups in the translate handlers before real binaries work; the table is the
//! first half.

use super::{GuestAbi, Op};

pub struct FreeBsd;

// FreeBSD amd64 syscall numbers (sys/sys/syscall.h).
#[allow(dead_code)]
mod n {
    pub const READ: u64 = 3; pub const WRITE: u64 = 4; pub const OPEN: u64 = 5;
    pub const CLOSE: u64 = 6; pub const LSEEK: u64 = 199; pub const PREAD: u64 = 475; pub const SYSARCH: u64 = 165;
    pub const SIGALTSTACK: u64 = 53; pub const SIGPROCMASK: u64 = 340; pub const SIGACTION: u64 = 416;
    pub const THR_NEW: u64 = 455; pub const GETRLIMIT: u64 = 194; pub const SETRLIMIT: u64 = 195; pub const SYSCTL: u64 = 202; pub const UMTX_OP: u64 = 454; pub const GETPID: u64 = 20; pub const GETPPID: u64 = 39; pub const GETUID: u64 = 24; pub const GETEUID: u64 = 25; pub const GETGID: u64 = 47; pub const GETEGID: u64 = 43;
    pub const PWRITE: u64 = 476; pub const EXIT: u64 = 1; pub const FSTAT: u64 = 189; pub const FSTAT_NEW: u64 = 551; pub const FSTATAT_NEW: u64 = 552;
    pub const FTRUNCATE: u64 = 480; pub const FSYNC: u64 = 95; pub const FCNTL: u64 = 92;
    pub const DUP: u64 = 41; pub const DUP2: u64 = 90; pub const IOCTL: u64 = 54;
    pub const GETDIRENTRIES: u64 = 272; pub const FSTATAT: u64 = 493;
    pub const MMAP: u64 = 477; pub const MUNMAP: u64 = 73; pub const BREAK: u64 = 17;
    pub const CLOCK_GETTIME: u64 = 232; pub const GETRANDOM: u64 = 548;
    pub const OPENAT: u64 = 499; pub const SENDFILE: u64 = 393; pub const POLL: u64 = 209;
    pub const FCHMOD: u64 = 124; pub const FCHOWN: u64 = 123; pub const FCHDIR: u64 = 176;
    pub const FLOCK: u64 = 131; pub const FSYNC_RANGE: u64 = u64::MAX;
}

impl GuestAbi for FreeBsd {
    fn name(&self) -> &'static str { "freebsd" }
    fn verified(&self) -> bool { false }
    fn op(&self, nr: u64) -> Option<Op> {
        Some(match nr {
            x if x == n::READ => Op::Read,
            x if x == n::WRITE => Op::Write,
            x if x == n::OPEN => Op::Open,
            x if x == n::OPENAT => Op::OpenAt,
            x if x == n::CLOSE => Op::Close,
            x if x == n::LSEEK => Op::Lseek,
            x if x == n::SYSARCH => Op::Sysarch,
            x if x == n::SIGALTSTACK => Op::Sigaltstack,
            x if x == n::SIGPROCMASK => Op::Sigprocmask,
            x if x == n::SIGACTION => Op::Sigaction,
            x if x == n::THR_NEW => Op::ThrNew,
            x if x == n::GETRLIMIT => Op::Getrlimit,
            x if x == n::SETRLIMIT => Op::Setrlimit,
            x if x == n::SYSCTL => Op::Sysctl,
            x if x == n::UMTX_OP => Op::Umtx,
            x if x == n::GETPID => Op::Getpid,
            x if x == n::GETPPID => Op::Getppid,
            x if x == n::GETUID => Op::Getuid,
            x if x == n::GETEUID => Op::Geteuid,
            x if x == n::GETGID => Op::Getgid,
            x if x == n::GETEGID => Op::Getegid,
            x if x == n::PREAD => Op::Pread64,
            x if x == n::PWRITE => Op::Pwrite64,
            x if x == n::EXIT => Op::Exit,
            x if x == n::FSTAT => Op::Fstat,
            x if x == n::FSTAT_NEW => Op::Fstat,
            x if x == n::FSTATAT => Op::Newfstatat,
            x if x == n::GETDIRENTRIES => Op::Getdents64, // FreeBSD getdirentries ~ getdents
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
            x if x == n::SENDFILE => Op::Sendfile,
            x if x == n::POLL => Op::Poll,
            x if x == n::FCHMOD => Op::Fchmod,
            x if x == n::FCHOWN => Op::Fchown,
            x if x == n::FCHDIR => Op::Fchdir,
            x if x == n::FLOCK => Op::Flock,
            _ => return None,
        })
    }
}
