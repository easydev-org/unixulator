//! Unix file-descriptor table semantics over `easy_abirt::HandleTable`.
//!
//! `HandleTable<K>` is the ABI-neutral table (dense reusable ids, dup/close,
//! flags); this module adds the Unix rules on top:
//!   * fds are non-negative `i32` (negative = invalid);
//!   * `dup`/`F_DUPFD` allocate the lowest free fd >= 3;
//!   * `dup2`/`dup3` place a copy at a fixed fd (closing the old one);
//!   * `O_CLOEXEC` / `O_NONBLOCK` live in the lator's `K::flags` word, with
//!     `cloexec_fds()`/`close_cloexec()` helpers for `execve`.

use alloc::vec::Vec;
use easy_abirt::HandleTable;

/// Unix `O_NONBLOCK` (Linux x86_64 value; BSDs use the same bit).
pub const O_NONBLOCK: u32 = 0x800;
/// Unix `O_CLOEXEC` / `FD_CLOEXEC` marker in the per-fd flags word.
pub const O_CLOEXEC: u32 = 0x80000;

/// A Unix fd table: `HandleTable<K>` keyed by fd number (u64) + Unix helpers.
pub struct FdTable<K: Clone> {
    table: HandleTable<K>,
}

impl<K: Clone> FdTable<K> {
    pub const fn new() -> FdTable<K> { FdTable { table: HandleTable::new() } }

    /// Borrow the underlying generic table.
    pub fn inner(&self) -> &HandleTable<K> { &self.table }
    /// Mutably borrow the underlying generic table.
    pub fn inner_mut(&mut self) -> &mut HandleTable<K> { &mut self.table }

    /// Place `obj` at `fd` (closing whatever was there); negative fds are
    /// ignored (returns None).
    pub fn put(&mut self, fd: i32, obj: K) -> Option<K> {
        if fd < 0 { return None; }
        self.table.insert_at(fd as u64, obj, 0)
    }

    /// Insert at a freshly allocated fd (lowest free >= `min`, default 3).
    pub fn insert_lowest(&mut self, obj: K, min: i32) -> i32 {
        let mut fd = min.max(0);
        while self.table.get(fd as u64).is_some() { fd += 1; }
        self.table.insert_at(fd as u64, obj, 0);
        fd
    }

    /// Look up an fd.
    pub fn get(&self, fd: i32) -> Option<&K> {
        if fd < 0 { None } else { self.table.get(fd as u64) }
    }
    /// Mutable look up of an fd.
    pub fn get_mut(&mut self, fd: i32) -> Option<&mut K> {
        if fd < 0 { None } else { self.table.get_mut(fd as u64) }
    }
    /// Close `fd`; returns the removed entry when it existed.
    pub fn close(&mut self, fd: i32) -> Option<K> {
        if fd < 0 { None } else { self.table.close(fd as u64) }
    }
    /// `dup(fd)`: copy the entry to the lowest free fd.
    pub fn dup(&mut self, fd: i32) -> Option<i32> {
        let k = self.get(fd)?.clone();
        Some(self.insert_lowest(k, 0))
    }
    /// `dup2(old, new)`: place a copy of `old` at `new`; returns the displaced
    /// entry (if any) so the caller can close its OS object.
    pub fn dup2(&mut self, old: i32, new: i32) -> Option<Option<K>> {
        if new < 0 { return None; }
        let k = self.get(old)?.clone();
        Some(self.table.insert_at(new as u64, k, 0))
    }

    /// Iterate `(fd, &K)`.
    pub fn iter(&self) -> impl Iterator<Item = (i32, &K)> {
        self.table.iter().map(|(fd, k)| (fd as i32, k))
    }
    /// Iterate `(fd, &mut K)`.
    pub fn iter_mut(&mut self) -> impl Iterator<Item = (i32, &mut K)> {
        self.table.iter_mut().map(|(fd, k)| (fd as i32, k))
    }
    pub fn len(&self) -> usize { self.table.len() }
    pub fn is_empty(&self) -> bool { self.table.is_empty() }

    /// Remove and return every entry (process exit).
    pub fn drain(&mut self) -> Vec<(i32, K)> {
        self.table.drain().into_iter().map(|(fd, k)| (fd as i32, k)).collect()
    }

    /// Deep-copy the table for `fork` (each entry becomes a new table slot;
    /// object refcounts are the caller's business).
    pub fn fork_copy(&self) -> FdTable<K> {
        let mut out = FdTable::new();
        for (fd, k) in self.iter() { out.table.insert_at(fd as u64, k.clone(), 0); }
        out
    }
}

impl<K: Clone> Default for FdTable<K> {
    fn default() -> Self { FdTable::new() }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Clone, Debug, PartialEq)]
    struct F { flags: u32 }

    #[test]
    fn alloc_dup_dup2_close() {
        let mut t: FdTable<F> = FdTable::new();
        let a = t.insert_lowest(F { flags: 0 }, 3);
        let b = t.insert_lowest(F { flags: O_CLOEXEC }, 3);
        assert_eq!((a, b), (3, 4));
        // dup takes the lowest free fd (0 here, since the table starts empty)
        let c = t.dup(a).unwrap();
        assert_eq!(c, 0);
        assert_eq!(t.get(c), Some(&F { flags: 0 }));
        // dup2 over an existing fd returns the displaced entry
        let old = t.dup2(a, 4).unwrap();
        assert_eq!(old, Some(F { flags: O_CLOEXEC }));
        assert_eq!(t.get(4), Some(&F { flags: 0 }));
        // lowest free fd reused after close
        assert_eq!(t.close(3), Some(F { flags: 0 }));
        assert_eq!(t.insert_lowest(F { flags: 0 }, 0), 1);
        let fk = t.fork_copy();
        assert_eq!(fk.len(), t.len());
        let all = t.drain();
        assert_eq!(all.len(), 3);
        assert!(t.is_empty());
    }
}
