//! Syscall-trap backends. One per environment; all implement [`crate::trap::Trap`].

/// base-linux ptrace backend (std only; the easyos no_std build omits it).
#[cfg(feature = "std")]
pub mod ptrace;
/// The easyos microkernel backend (verified control path; reference design).
pub mod easyos;
