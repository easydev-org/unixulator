//! ux-linux — Linux personality for easyos (STUB).
//!
//! This crate is the Linux counterpart of `ux-freebsd` and `ux-illumos` and
//! the future home of the Linux-specific policy that currently lives in the
//! `linuxserver` binary (`src/main.rs`):
//!   * Linux x86_64 syscall numbers and the `-errno` return convention;
//!   * Linux struct layouts (`stat`, `statx`, `dirent`, `sigaction`, ...);
//!   * `epoll`/`eventfd`/`timerfd`/`signalfd` wait backend
//!     (`easy_abirt::WaitBackend`);
//!   * `/proc` synthesis, DRM virtual devices, `/dev/fb0`, evdev;
//!   * `PT_INTERP` path `/lib64/ld-linux-x86-64.so.2`.
//!
//! Shared Unix semantics (fd table, POSIX signal state, Unix paths, layout
//! framework) come from `ux-unix`; ABI-neutral mechanism comes from
//! `easy-abirt`. The live implementation is still `linuxserver`'s
//! `LinuxPersonality` in `src/main.rs`; this crate is a **stub** so the
//! personality set is symmetric (`ux-linux`, `ux-freebsd`, `ux-illumos`) and
//! the Linux policy can be moved here incrementally.
//!
//! **Status: stub** — `syscall()` returns `ENOSYS` (Linux `-38`) and `fault()`
//! reports `Signal`.

#![no_std]
#![allow(unsafe_code, dead_code)]

extern crate alloc;

use easy_abirt::{FaultAction, FaultEvent, Outcome, Personality};

/// Linux `ENOSYS`.
pub const ENOSYS: i64 = -38;

/// Stub guest state: the real Linux lator will hold its process/thread table
/// (`Vec<Proc>` in linuxserver today), address spaces and `ux_unix` fd/signal
/// state here.
pub struct LinuxState;

/// Stub guest thread.
pub struct LinuxThread {
    pub tid: u64,
}

/// Linux personality (stub).
pub struct LinuxPersonality;

impl Personality for LinuxPersonality {
    type State = LinuxState;

    fn syscall(_state: &mut LinuxState, _tid: u64, _nr: u64, _args: &[u64; 6]) -> Outcome {
        Outcome::Done(ENOSYS)
    }

    fn fault(_state: &mut LinuxState, _ev: FaultEvent) -> FaultAction {
        FaultAction::Signal
    }

    fn user_exception(_state: &mut LinuxState, _tid: u64, _vector: u64, _pc: u64) -> Outcome {
        Outcome::Exited(-4)
    }

    fn cap_fault(_state: &mut LinuxState, _tid: u64, _cptr: u64) -> Outcome {
        Outcome::Exited(-11)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stub_returns_enosys() {
        let mut st = LinuxState;
        assert_eq!(LinuxPersonality::syscall(&mut st, 1, 1, &[0; 6]), Outcome::Done(ENOSYS));
        assert_eq!(LinuxPersonality::fault(&mut st, FaultEvent { addr: 0x1000, is_write: false, is_exec: false }), FaultAction::Signal);
    }
}
