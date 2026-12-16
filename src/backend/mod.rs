//! Syscall-trap backends. One per environment; all implement [`crate::trap::Trap`].

pub mod ptrace;
// pub mod easyos; // future: SET_SUPERVISOR/FAULT_INFO/TASK_RESUME backend
