#![cfg_attr(not(feature = "std"), no_std)]
//! unixulator core library — the backend-agnostic syscall translation core.
//!
//! The `unixulator` binary (base-linux ptrace backend) and the future easyos
//! backend both drive this same core: a per-guest syscall-number table, an
//! `Op`-based translation dispatch, and an fd/rootfs model. Only the [`trap::Trap`]
//! implementation and the [`translate::FileSys`]/[`translate::Console`] backends
//! differ between hosts.
//!
//! Build targets:
//!   * default (`std` feature): links std, used by the ptrace bin.
//!   * `no_std` (no `std` feature): for the easyos backend; the core uses `alloc`
//!     only (BTreeMap fd table, Vec/String), and the debug `std::env`/`eprintln`
//!     tracing compiles out.

extern crate alloc;

#[cfg(feature="std")]
pub mod arch;
pub mod guest;
pub mod translate;
pub mod trap;
