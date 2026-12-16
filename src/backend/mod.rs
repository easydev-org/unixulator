//! Syscall-trap backends. One per environment; all implement [`crate::trap::Trap`].

pub mod ptrace;
/// The easyos microkernel backend (verified control path; reference design).
pub mod easyos;
