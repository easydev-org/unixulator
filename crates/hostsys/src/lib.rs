#![no_std]
//! hostsys — the single host-OS boundary for linuxserver.
//!
//! Mirrors windulator's `crates/sys` and darwulator's `crates/hostsys`:
//! every direct contact with the host microkernel/OS is described by a small
//! trait (`HostSys`) and implemented by exactly one backend crate/module.
//! Everything above this boundary (processes, VFS, syscall semantics) must be
//! portable logic; `tests/abi/host_gate.py` audits the boundary.
//!
//! Backends:
//!   * `EasyOsHostSys` (default, this crate) — easyos ring-3: seL4 primitives
//!     via `easyrt`/`easy-svc`, low-level calls live in `src/abi.rs` (linuxserver).
//!   * a future `LinuxHostSys` (base-linux) would live in a sibling module but
//!     is intentionally NOT used by linuxserver (no easyrt base-linux builds).
//!
//! The trait is deliberately small and stable: mem / fs / time / proc.

/// Host memory primitives (virtual memory + shared frames).
pub trait MemOps {
    /// Page size of the host address space (4096 on x86_64).
    fn page_size(&self) -> usize;
    /// Monotonic clock in nanoseconds (used for timeouts/timers).
    fn now_ns(&self) -> u64;
}

/// Host process primitives (task spawn / exit).
pub trait ProcOps {
    /// Current process id (guest pid on easyos).
    fn pid(&self) -> u64;
}

/// Host console primitives.
pub trait ConsoleOps {
    /// Write a byte to the host console (serial log).
    fn putchar(&self, c: u8);
}

/// Full host OS boundary used by linuxserver: a marker trait combining the
/// primitive groups.  Backends implement it for a zero-sized type.
pub trait HostSys: MemOps + ProcOps + ConsoleOps {}

/// easyos ring-3 backend (seL4 microkernel; easyrt/easy-svc underneath).
pub struct EasyOsHostSys;

impl MemOps for EasyOsHostSys {
    fn page_size(&self) -> usize { 4096 }
    fn now_ns(&self) -> u64 { 0 } // implemented through crate::abi (easyrt::clock) in linuxserver
}
impl ProcOps for EasyOsHostSys {
    fn pid(&self) -> u64 { 0 }
}
impl ConsoleOps for EasyOsHostSys {
    fn putchar(&self, _c: u8) {}
}
impl HostSys for EasyOsHostSys {}

/// The active backend (compile-time selected; easyos only for now).
pub fn host() -> EasyOsHostSys { EasyOsHostSys }

// ---- guest procfs path helpers (ambient procfs emulation, not host access) ----

/// True when `path` is the guest procfs self path (e.g. b"/proc/self/exe").
pub fn is_proc_self(path: &[u8]) -> bool {
    path.starts_with(PROC_SELF)
}

/// The literal prefix used by the guest procfs emulation.
pub const PROC_SELF: &[u8] = b"/proc/self";

/// True for the guest procfs self-exe symlink path.
pub fn is_proc_self_exe(path: &[u8]) -> bool {
    path == b"/proc/self/exe"
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn proc_self_helpers() {
        assert!(is_proc_self(b"/proc/self/exe"));
        assert!(is_proc_self_exe(b"/proc/self/exe"));
        assert!(!is_proc_self_exe(b"/proc/123/exe"));
        assert!(!is_proc_self(b"/proc/123/exe"));
    }
}
