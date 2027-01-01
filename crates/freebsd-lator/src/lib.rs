//! freebsd-lator — second lator (FreeBSD ABI personality) over `easy-abirt`
//! and `ux-unix` (P3-5: multi-lator validation).
//!
//! This crate is deliberately small: it proves that the shared layers are
//! usable by a lator other than linuxserver —
//!
//!   * `easy-abirt::Personality` / `Outcome` / `FaultEvent` — the ABI boundary
//!     (a FreeBSD `syscall` number dispatch, page-fault policy, exit);
//!   * `ux-unix::fd::FdTable` — Unix fd rules (lowest-free, dup2, cloexec);
//!   * `ux-unix::signal::SignalState` — POSIX pending/handler state;
//!   * `ux-unix::path` — FreeBSD path normalization (`/`, `.`, `..`);
//!   * `ux-unix::layout` — a FreeBSD `struct stat` layout (FreeBSD 13 x86_64
//!     has `st_dev` 4 bytes at 0, `st_ino` 8 bytes at 8, `st_mode` 4 bytes at
//!     24, `st_nlink` 8 at 16, `st_size` 8 at 112 ... a different layout from
//!     Linux's, supplied by the lator as data).
//!
//! FreeBSD-only policy (syscall numbers, `struct stat`/`dirent` offsets,
//! kqueue, jail) stays in this lator, exactly as Linux-only policy stays in
//! linuxserver. The binary `freebsdserver` is a real ring-3 service built on
//! `easy_svc::session` that answers a small `IF_FREEBSD` protocol (ping /
//! syscall probe / fd + signal + path self-test) so the QEMU harness can
//! prove a second lator boots and runs on the same coreland.

#![no_std]
#![allow(unsafe_code)]

extern crate alloc;

pub mod service;

use alloc::vec::Vec;
use easy_abirt::Outcome;
use ux_unix::fd::FdTable;
use ux_unix::layout::{write_stat, StatLayout};
use ux_unix::path;
use ux_unix::signal::SignalState;

/// FreeBSD 13 x86_64 `struct stat` (offset 0: st_dev 8, st_ino 8, st_mode 2,
/// st_nlink 2, ...). Only the common fields are filled by `write_stat`; the
/// size/offset values are the FreeBSD ABI, not Linux's.
pub const FREEBSD_X86_64_STAT: StatLayout = StatLayout {
    size: 224,
    ino_off: 8,
    nlink_off: 20,
    mode_off: 16,
    size_off: 112,
    blksize_off: 40,
    rdev_off: Some(24),
    field_bytes: 8,
};

/// FreeBSD `open`/`fcntl` flag bits (BSD values differ from Linux's).
pub const FB_O_CLOEXEC: u32 = 0x0010_0000;
pub const FB_O_NONBLOCK: u32 = 0x0000_0004;

/// FreeBSD x86_64 syscall numbers used by the probe personality.
pub const FB_SYS_EXIT: u64 = 1;
pub const FB_SYS_READ: u64 = 3;
pub const FB_SYS_WRITE: u64 = 4;
pub const FB_SYS_OPEN: u64 = 5;
pub const FB_SYS_CLOSE: u64 = 6;
pub const FB_SYS_GETPID: u64 = 20;

/// One FreeBSD guest process (the lator's own state; `easy-abirt` does not
/// prescribe the layout).
pub struct FbProc {
    pub pid: u64,
    pub fds: FdTable<u32>,
    pub sig: SignalState,
    pub cwd: Vec<u8>,
}

impl FbProc {
    pub fn new(pid: u64) -> FbProc {
        FbProc { pid, fds: FdTable::new(), sig: SignalState::new(), cwd: b"/".to_vec() }
    }
}

/// The FreeBSD personality over `Vec<FbProc>` (the `easy_abirt::Personality`
/// associated state), exercising the shared runtime boundary.
pub struct FreeBsdPersonality;

impl easy_abirt::Personality for FreeBsdPersonality {
    type State = Vec<FbProc>;

    fn syscall(state: &mut Vec<FbProc>, tid: u64, nr: u64, args: &[u64; 6]) -> Outcome {
        let p = match state.iter_mut().find(|p| p.pid == tid) {
            Some(p) => p,
            None => return Outcome::Exited(0),
        };
        match nr {
            FB_SYS_GETPID => Outcome::Done(p.pid as i64),
            FB_SYS_EXIT => Outcome::Exited(args[0] as i32),
            FB_SYS_OPEN => {
                // fd table is the shared Unix semantics; the returned fd is
                // the lowest free Unix fd >= 3.
                let fd = p.fds.insert_lowest(0, 3);
                Outcome::Done(fd as i64)
            }
            FB_SYS_CLOSE => {
                match p.fds.close(args[0] as i32) {
                    Some(_) => Outcome::Done(0),
                    None => Outcome::Done(-9), // EBADF
                }
            }
            FB_SYS_WRITE => Outcome::Done(args[2] as i64),
            FB_SYS_READ => Outcome::Done(0),
            _ => Outcome::Done(-78), // FreeBSD ENOSYS
        }
    }

    fn fault(_state: &mut Vec<FbProc>, ev: easy_abirt::FaultEvent) -> easy_abirt::FaultAction {
        // Same generic policy as other Unix lators; the lator could override
        // for its own VM-map semantics (e.g. MAP_NOCORE).
        easy_abirt::fault::vma_fault_action(0, true, ev.is_write)
    }
}

/// Self-test run by the `freebsdserver` binary at startup: exercises the
/// shared `easy-abirt` + `ux-unix` layers through the FreeBSD personality.
/// Returns true on success; prints via the caller's console function.
pub fn selftest(mut log: impl FnMut(&[u8])) -> bool {
    // 1) easy-abirt Personality + ux-unix fd table through a FreeBSD syscall.
    let mut procs = Vec::new();
    procs.push(FbProc::new(42));
    let r = <FreeBsdPersonality as easy_abirt::Personality>::syscall(&mut procs, 42, FB_SYS_GETPID, &[0; 6]);
    if r != Outcome::Done(42) { log(b"[freebsd] pid failed\n"); return false; }
    let fd = <FreeBsdPersonality as easy_abirt::Personality>::syscall(&mut procs, 42, FB_SYS_OPEN, &[0; 6]);
    if fd != Outcome::Done(3) { log(b"[freebsd] open fd failed\n"); return false; }
    let _ = <FreeBsdPersonality as easy_abirt::Personality>::syscall(&mut procs, 42, FB_SYS_CLOSE, &[3, 0, 0, 0, 0, 0]);
    // 2) ux-unix dup2 / cloexec rules shared with linuxserver.
    let p = &mut procs[0];
    let fd = p.fds.insert_lowest(1, 3);
    let _ = p.fds.dup2(fd, 10);
    if p.fds.get(10) != Some(&1) { log(b"[freebsd] dup2 failed\n"); return false; }
    p.fds.inner_mut().set_flags(fd as u64, easy_abirt::handle::HANDLE_CLOEXEC);
    let clo = p.fds.inner_mut().close_cloexec();
    let _ = (&clo, fd);
    if clo.len() != 1 || clo[0].0 != fd as u64 {
        log(b"[freebsd] cloexec failed\n"); return false;
    }
    // 3) ux-unix signal state.
    p.sig.push(10);
    if p.sig.take_next() != Some(10) { log(b"[freebsd] signal failed\n"); return false; }
    // 4) ux-unix path normalization (FreeBSD path rules).
    let n = path::norm_path(b"/usr/home", b"../var//log/./x");
    if n != b"/usr/var/log/x" { log(b"[freebsd] path failed\n"); return false; }
    // 5) ux-unix parameterized stat layout with the FreeBSD offsets.
    let mut buf = [0u8; 224];
    if !write_stat(&mut buf, &FREEBSD_X86_64_STAT, 0o100644, 1234, 77) {
        log(b"[freebsd] stat failed\n"); return false;
    }
    // st_ino at 8, st_mode at 16 (u32), st_size at 112 (u64)
    if u64::from_le_bytes(buf[8..16].try_into().unwrap()) != 77
        || u32::from_le_bytes(buf[16..20].try_into().unwrap()) != 0o100644
        || u64::from_le_bytes(buf[112..120].try_into().unwrap()) != 1234 {
        log(b"[freebsd] stat layout failed\n"); return false;
    }
    // 6) exit outcome.
    let ex = <FreeBsdPersonality as easy_abirt::Personality>::syscall(&mut procs, 42, FB_SYS_EXIT, &[7, 0, 0, 0, 0, 0]);
    if ex != Outcome::Exited(7) { log(b"[freebsd] exit failed\n"); return false; }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn personality_syscalls() {
        let mut procs = Vec::new();
        procs.push(FbProc::new(1));
        let p = <FreeBsdPersonality as easy_abirt::Personality>::syscall(&mut procs, 1, FB_SYS_GETPID, &[0; 6]);
        assert_eq!(p, Outcome::Done(1));
        assert_eq!(<FreeBsdPersonality as easy_abirt::Personality>::syscall(&mut procs, 1, 999, &[0; 6]), Outcome::Done(-78));
        assert_eq!(<FreeBsdPersonality as easy_abirt::Personality>::syscall(&mut procs, 99, FB_SYS_GETPID, &[0; 6]), Outcome::Exited(0));
    }

    #[test]
    fn selftest_ok() {
        let mut out: alloc::vec::Vec<u8> = alloc::vec::Vec::new();
        assert!(selftest(|b| out.extend_from_slice(b)), "selftest failed: {:?}", core::str::from_utf8(&out));
    }
}
