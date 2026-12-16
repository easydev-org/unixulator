//! Per-architecture syscall-register mapping.
//!
//! The ptrace backend and the translation table are written once; only the
//! `user_regs_struct` layout and the syscall numbers differ per target. Each arch
//! module exposes the same small set of operations over `libc::user_regs_struct`
//! so `backend::ptrace` and `Regs` stay target-agnostic.
//!
//! Phase 1 ships x86_64 (base-linux + qemu). aarch64 and riscv64 provide the
//! mapping now (their `user_regs_struct` differs: aarch64 is `regs[31]` with
//! nr=x8, args=x0..x5, ret=x0; riscv64 is `a0..a5`, nr=a7, ret=a0) so wiring a
//! base-linux ptrace run on those hosts is a matter of the syscall-number table,
//! not new architecture code.

#[cfg(target_arch = "x86_64")]
pub mod x86_64;
#[cfg(target_arch = "x86_64")]
pub use x86_64 as cur;

#[cfg(target_arch = "aarch64")]
pub mod aarch64;
#[cfg(target_arch = "aarch64")]
pub use aarch64 as cur;

#[cfg(target_arch = "riscv64")]
pub mod riscv64;
#[cfg(target_arch = "riscv64")]
pub use riscv64 as cur;

/// The host architecture name (for logs / CI matrices).
pub const NAME: &str = if cfg!(target_arch = "x86_64") {
    "x86_64"
} else if cfg!(target_arch = "aarch64") {
    "aarch64"
} else if cfg!(target_arch = "riscv64") {
    "riscv64"
} else {
    "unknown"
};
