//! ux-freebsd — FreeBSD personality for easyos (STUB).
//!
//! Planned layout (same shape as unixulator's Linux personality):
//!   * [`FreeBsdPersonality`] implements `easy_abirt::Personality` over the
//!     lator's own process/thread table;
//!   * FreeBSD syscall numbers and argument conventions (int 0x80 / syscall,
//!     `CF` carry + errno return convention);
//!   * FreeBSD struct layouts (`stat`, `dirent`, `sigaction`, `kevent`, ...);
//!   * `kqueue`/`kevent` wait backend (`easy_abirt::WaitBackend`);
//!   * FreeBSD interpreter path (`/libexec/ld-elf.so.1`), `procfs`/`sysctl`.
//!
//! Shared Unix semantics (fd table, POSIX signal state, Unix paths) come from
//! `ux-unix`; ABI-neutral mechanism comes from `easy-abirt`. The Linux
//! personality is the `linuxserver` binary itself (src/main.rs + src/abi.rs +
//! vfs_mod.rs + drm_virt.rs), which is why there is no `ux-linux` crate. This crate holds
//! only the FreeBSD personality.
//!
//! **Status: stub placeholder** — no syscall is implemented yet; every syscall
//! returns `ENOSYS` (FreeBSD errno 78) and every fault is reported as `Signal`.
//!
//! Note: a lator is deployed as a **server binary** (like `linuxserver`), not
//! as a library. If/when FreeBSD becomes a real lator it should become its own
//! server binary (e.g. `freebsdserver` in its own repository, depending on
//! `easy-abirt` + `ux-unix`), not a crate exported for others to link. This
//! crate is only a placeholder for the personality module layout.

#![no_std]
#![allow(unsafe_code, dead_code)]

extern crate alloc;

use easy_abirt::{FaultAction, FaultEvent, Outcome, Personality};

/// FreeBSD `ENOSYS`.
pub const ENOSYS: i64 = -78;

/// Stub guest state: the real FreeBSD lator will hold its process/thread
/// table, address spaces and `ux_unix` fd/signal state here.
pub struct FreeBsdState;

/// Stub guest thread.
pub struct FreeBsdThread {
    pub tid: u64,
}

/// FreeBSD personality (stub).
pub struct FreeBsdPersonality;

impl Personality for FreeBsdPersonality {
    type State = FreeBsdState;

    fn syscall(_state: &mut FreeBsdState, _tid: u64, _nr: u64, _args: &[u64; 6]) -> Outcome {
        Outcome::Done(ENOSYS)
    }

    fn fault(_state: &mut FreeBsdState, _ev: FaultEvent) -> FaultAction {
        FaultAction::Signal
    }

    fn user_exception(_state: &mut FreeBsdState, _tid: u64, _vector: u64, _pc: u64) -> Outcome {
        Outcome::Exited(-4)
    }

    fn cap_fault(_state: &mut FreeBsdState, _tid: u64, _cptr: u64) -> Outcome {
        Outcome::Exited(-11)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stub_returns_enosys() {
        let mut st = FreeBsdState;
        assert_eq!(FreeBsdPersonality::syscall(&mut st, 1, 1, &[0; 6]), Outcome::Done(ENOSYS));
        assert_eq!(FreeBsdPersonality::fault(&mut st, FaultEvent { addr: 0x1000, is_write: false, is_exec: false }), FaultAction::Signal);
    }
}
