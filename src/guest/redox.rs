//! Redox OS guest ABI.
//!
//! Redox — "B" guest in principle (it has its own Unix-like syscall table). But Redox
//! does NOT share Linux/BSD syscall numbers, and has **almost no third-party binaries**
//! (programs are recompiled from Rust). `verified() == false`: placeholder table; the
//! numbers must come from Redox's `src/syscall` header before any real use. Included
//! for architectural completeness, not because a Redox binary ecosystem exists.

use super::{GuestAbi, Op};

pub struct Redox;

impl GuestAbi for Redox {
    fn name(&self) -> &'static str { "redox" }
    fn verified(&self) -> bool { false }
    fn op(&self, _nr: u64) -> Option<Op> {
        // Redox numbers are not transcribed yet — nothing to run anyway (see doc).
        None
    }
}
