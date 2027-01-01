//! POSIX signal state shared by Unix-family lators.
//!
//! A per-process `SignalState`: the pending signal list, the handler table
//! (`0` = default, `1` = ignore, else guest handler address), the restorer
//! address and the saved-frame slot used while a handler runs. The lator
//! still decides how to build `sigaction`/`siginfo` layouts and how a signal
//! is delivered to its guest ABI (Linux pushes a signal frame on the stack,
//! BSDs have their own frame format).

use alloc::vec::Vec;
use alloc::collections::BTreeMap;

/// POSIX signal state of one process.
#[derive(Clone)]
pub struct SignalState {
    /// Pending signal numbers, delivered at syscall return.
    pub pending: Vec<u32>,
    /// Handler addresses per signal (0 = default, 1 = ignore).
    pub handlers: BTreeMap<u32, u64>,
    /// Restorer address (Linux `sa_restorer`).
    pub restorer: u64,
    /// Saved user context while a handler runs.
    pub saved: Option<[u64; 10]>,
}

impl SignalState {
    pub const fn new() -> SignalState {
        SignalState { pending: Vec::new(), handlers: BTreeMap::new(), restorer: 0, saved: None }
    }

    /// Queue a signal number.
    pub fn push(&mut self, sig: u32) { self.pending.push(sig); }
    /// True when any signal is pending.
    pub fn has_pending(&self) -> bool { !self.pending.is_empty() }
    /// Pop the next pending signal (FIFO).
    pub fn take_next(&mut self) -> Option<u32> {
        if self.pending.is_empty() { None } else { Some(self.pending.remove(0)) }
    }
    /// True when a pending signal matches `mask` (bit `sig & 63`).
    pub fn has_pending_in(&self, mask: u64) -> bool {
        self.pending.iter().any(|&s| (mask >> (s & 63)) & 1 != 0)
    }
    /// Pop the first pending signal matching `mask`.
    pub fn take_in(&mut self, mask: u64) -> Option<u32> {
        let i = self.pending.iter().position(|&s| (mask >> (s & 63)) & 1 != 0)?;
        Some(self.pending.remove(i))
    }
    /// Install a handler (0 = default, 1 = ignore, else guest address).
    pub fn set_handler(&mut self, sig: u32, addr: u64) { self.handlers.insert(sig, addr); }
    /// Handler for `sig` (0 when unset).
    pub fn handler(&self, sig: u32) -> u64 { *self.handlers.get(&sig).unwrap_or(&0) }
    /// True when `sig` has a guest handler installed.
    pub fn has_handler(&self, sig: u32) -> bool { self.handler(sig) > 1 }
    /// Set the restorer address (0 keeps the current one).
    pub fn set_restorer(&mut self, restorer: u64) { if restorer != 0 { self.restorer = restorer; } }
}

impl Default for SignalState {
    fn default() -> Self { SignalState::new() }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pending_and_handlers() {
        let mut s = SignalState::new();
        s.push(10);
        s.push(14);
        assert!(s.has_pending());
        assert!(s.has_pending_in(1 << 10));
        assert_eq!(s.take_in(1 << 10), Some(10));
        assert_eq!(s.take_next(), Some(14));
        assert_eq!(s.take_next(), None);
        s.set_handler(10, 0x400000);
        assert!(s.has_handler(10));
        assert!(!s.has_handler(11));
        s.set_restorer(0x1234);
        assert_eq!(s.restorer, 0x1234);
        s.set_restorer(0);
        assert_eq!(s.restorer, 0x1234);
    }
}
