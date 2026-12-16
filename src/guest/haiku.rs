//! Haiku (BeOS) guest ABI.
//!
//! Haiku — "B" guest for command-line programs (its own POSIX-like syscall table),
//! ELF binaries. But the interesting Haiku apps use the **BeOS kits** (`libbe`:
//! BApplication/BWindow/BMessage) which live ABOVE the syscall boundary → those need
//! API-level reimplementation (C), like a GUI. `verified() == false`: placeholder;
//! numbers must come from Haiku's `headers/os/kernel/syscalls.h`. Small ecosystem.

use super::{GuestAbi, Op};

pub struct Haiku;

impl GuestAbi for Haiku {
    fn name(&self) -> &'static str { "haiku" }
    fn verified(&self) -> bool { false }
    fn op(&self, _nr: u64) -> Option<Op> {
        // Haiku numbers not transcribed yet; CLI-only value, small ecosystem.
        None
    }
}
