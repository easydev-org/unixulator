//! ux-illumos — illumos (Solaris) personality for easyos (STUB).
//!
//! Planned layout (same shape as unixulator's Linux personality):
//!   * [`IllumosPersonality`] implements `easy_abirt::Personality` over the
//!     lator's own process/thread table;
//!   * illumos syscall numbers and the `CF` carry + errno return convention
//!     (`syscall` instruction on x86_64);
//!   * Solaris struct layouts (`stat` v1/v2, `dirent`, `sigaction`, ...);
//!   * event ports (`port_create`/`port_associate`/`port_get`) wait backend
//!     (`easy_abirt::WaitBackend`);
//!   * `/lib/amd64/ld.so.1` interpreter, `/proc` (Solaris flavour), zones.
//!
//! Shared Unix semantics (fd table, POSIX signal state, Unix paths) come from
//! `ux-unix`; ABI-neutral mechanism comes from `easy-abirt`. The Linux
//! personality is the `linuxserver` binary itself (src/main.rs + src/abi.rs +
//! vfs_mod.rs + drm_virt.rs), which is why there is no `ux-linux` crate. This crate holds
//! only the illumos personality.
//!
//! **Status: stub placeholder** — no syscall is implemented yet; every syscall
//! returns `ENOSYS` (illumos errno 90) and every fault is reported as `Signal`.
//!
//! Note: a lator is deployed as a **server binary** (like `linuxserver`), not
//! as a library. If/when illumos becomes a real lator it should become its own
//! server binary (e.g. `illumosserver` in its own repository, depending on
//! `easy-abirt` + `ux-unix`), not a crate exported for others to link. This
//! crate is only a placeholder for the personality module layout.

#![no_std]
#![allow(unsafe_code, dead_code)]

extern crate alloc;

use easy_abirt::{FaultAction, FaultEvent, Outcome, Personality};

/// illumos `ENOSYS`.
pub const ENOSYS: i64 = -90;

/// Stub guest state: the real illumos lator will hold its process/thread
/// table, address spaces and `ux_unix` fd/signal state here.
pub struct IllumosState;

/// Stub guest thread.
pub struct IllumosThread {
    pub tid: u64,
}

/// illumos personality (stub).
pub struct IllumosPersonality;

impl Personality for IllumosPersonality {
    type State = IllumosState;

    fn syscall(_state: &mut IllumosState, _tid: u64, _nr: u64, _args: &[u64; 6]) -> Outcome {
        Outcome::Done(ENOSYS)
    }

    fn fault(_state: &mut IllumosState, _ev: FaultEvent) -> FaultAction {
        FaultAction::Signal
    }

    fn user_exception(_state: &mut IllumosState, _tid: u64, _vector: u64, _pc: u64) -> Outcome {
        Outcome::Exited(-4)
    }

    fn cap_fault(_state: &mut IllumosState, _tid: u64, _cptr: u64) -> Outcome {
        Outcome::Exited(-11)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stub_returns_enosys() {
        let mut st = IllumosState;
        assert_eq!(IllumosPersonality::syscall(&mut st, 1, 1, &[0; 6]), Outcome::Done(ENOSYS));
        assert_eq!(IllumosPersonality::fault(&mut st, FaultEvent { addr: 0x1000, is_write: false, is_exec: false }), FaultAction::Signal);
    }
}
