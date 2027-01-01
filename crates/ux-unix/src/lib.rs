//! ux-unix — Unix/POSIX semantics shared by Unix-family lators.
//!
//! Everything here assumes Unix concepts (fds, POSIX signals, `/` paths,
//! Unix struct layouts). It therefore lives in the unixulator repository, not
//! in coreland: coreland's `easy-abirt` stays ABI-neutral and a Windows lator
//! never depends on this crate.
//!
//! The crate is a set of **composable modules**, not an inheritance hierarchy:
//!
//!   * [`fd`]      — `FdTable<K>`: Unix fd semantics over `easy_abirt::HandleTable`
//!                   (fd allocation, dup/dup2, O_CLOEXEC/O_NONBLOCK, fork copy,
//!                   close-on-exec drain);
//!   * [`signal`]  — `SignalState`: POSIX pending set, handler table, restorer
//!                   and saved-frame slot;
//!   * [`path`]    — Unix path normalization/joining (`/`, `.`, `..`);
//!   * [`layout`]  — parameterized `stat`/`dirent`/`sigaction` layout writer
//!                   (a lator supplies its ABI's offsets; Linux x86_64 is the
//!                   default constant).
//!
//! Linux-only policy (syscall numbers, Linux x86_64 layouts, epoll/eventfd/
//! timerfd/signalfd, /proc synthesis, DRM) stays in linuxserver.

#![no_std]
#![allow(unsafe_code)]

extern crate alloc;

pub mod fd;
pub mod layout;
pub mod path;
pub mod signal;
