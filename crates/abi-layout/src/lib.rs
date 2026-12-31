#![no_std]
//! abi_layout — Linux x86_64 kernel-ABI constants shared by linuxserver.
//!
//! Mirrors windulator's crates/abi / tools/abi: the constants below are
//! verified against the real kernel headers by tests/abi/syscall_gate.py
//! (syscall numbers), tests/abi/layout_gate.py (struct sizes/offsets) and
//! tests/semantics (behavioural oracle).  Keeping them in one place makes the
//! "ABI table" auditable and ready to be moved to a standalone crate (P3.1).

// Linux x86_64 errno values used across the syscall layer.
pub const EPERM: i64 = -1;
pub const ENOENT: i64 = -2;
pub const ESRCH: i64 = -3;
pub const EINTR: i64 = -4;
pub const EIO: i64 = -5;
pub const EBADF: i64 = -9;
pub const EAGAIN: i64 = -11;
pub const ENOMEM: i64 = -12;
pub const EACCES: i64 = -13;
pub const EFAULT: i64 = -14;
pub const EEXIST: i64 = -17;
pub const EISDIR: i64 = -21;
pub const EINVAL: i64 = -22;
pub const ENOTTY: i64 = -25;
pub const ENOSYS: i64 = -38;

// Kernel UAPI sizes on x86_64 (see tests/abi/layout_gate.py oracle).
pub const STAT_SIZE: usize = 144;
pub const STATX_SIZE: usize = 256;
pub const IOVEC_SIZE: usize = 16;
pub const EPOLL_EVENT_SIZE: usize = 12;
pub const EPOLL_EVENT_DATA_OFF: usize = 4;
pub const ITIMERSPEC_SIZE: usize = 32;
pub const SIGACTION_SIZE: usize = 152;
pub const SIGSET_SIZE: usize = 128;
pub const UTSNAME_SIZE: usize = 390;

/// poll/epoll event bits (kernel UAPI).
pub const EPOLLIN: u32 = 0x001;
pub const EPOLLOUT: u32 = 0x004;
pub const EPOLLERR: u32 = 0x008;
pub const EPOLLHUP: u32 = 0x010;
