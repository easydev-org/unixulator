//! Parameterized Unix struct-layout writers.
//!
//! `stat` / `dirent` / `sigaction` layouts differ between Unix ABIs (Linux
//! x86_64, FreeBSD, illumos, ...). A lator supplies its own offsets in a
//! [`StatLayout`]; the writer fills the common fields. The Linux x86_64
//! layout used by linuxserver is provided as a constant.

/// Byte offsets of the common `struct stat` fields.
#[derive(Clone, Copy, Debug)]
pub struct StatLayout {
    /// Total struct size (`sizeof(struct stat)`).
    pub size: usize,
    pub ino_off: usize,
    pub nlink_off: usize,
    pub mode_off: usize,
    pub size_off: usize,
    pub blksize_off: usize,
    pub rdev_off: Option<usize>,
    /// Width of the size/ino fields in bytes (4 on some 32-bit ABIs, 8 here).
    pub field_bytes: usize,
}

/// Linux x86_64 `struct stat` (144 bytes).
pub const LINUX_X86_64_STAT: StatLayout = StatLayout {
    size: 144,
    ino_off: 8,
    nlink_off: 16,
    mode_off: 24,
    size_off: 48,
    blksize_off: 56,
    rdev_off: Some(40),
    field_bytes: 8,
};

/// Write a zeroed `struct stat` with the given mode/size/ino (and optional
/// rdev) into `out` using `layout`. Returns false when `out` is too small.
pub fn write_stat(out: &mut [u8], layout: &StatLayout, mode: u32, size: u64, ino: u64) -> bool {
    if out.len() < layout.size { return false; }
    for b in out[..layout.size].iter_mut() { *b = 0; }
    let w = layout.field_bytes.min(8);
    let put = |out: &mut [u8], off: usize, v: u64| {
        let bytes = v.to_le_bytes();
        out[off..off + w].copy_from_slice(&bytes[..w]);
    };
    put(out, 0, 1);                       // st_dev
    put(out, layout.ino_off, ino);        // st_ino
    put(out, layout.nlink_off, 1);        // st_nlink
    out[layout.mode_off..layout.mode_off + 4].copy_from_slice(&mode.to_le_bytes());
    put(out, layout.size_off, size);      // st_size
    put(out, layout.blksize_off, 4096);   // st_blksize (glibc stdio buffer sizing)
    if let Some(off) = layout.rdev_off { put(out, off, 0); }
    true
}

/// Write `st_rdev` into an already-filled stat buffer.
pub fn set_stat_rdev(out: &mut [u8], layout: &StatLayout, rdev: u64) -> bool {
    match layout.rdev_off {
        Some(off) if off + layout.field_bytes.min(8) <= out.len() => {
            let bytes = rdev.to_le_bytes();
            let w = layout.field_bytes.min(8);
            out[off..off + w].copy_from_slice(&bytes[..w]);
            true
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn linux_stat_layout() {
        let mut buf = [0u8; 144];
        assert!(write_stat(&mut buf, &LINUX_X86_64_STAT, 0o100644, 1234, 7));
        assert_eq!(u32::from_le_bytes([buf[24], buf[25], buf[26], buf[27]]), 0o100644);
        assert_eq!(u64::from_le_bytes(buf[48..56].try_into().unwrap()), 1234);
        assert_eq!(u64::from_le_bytes(buf[8..16].try_into().unwrap()), 7);
        assert_eq!(u64::from_le_bytes(buf[56..64].try_into().unwrap()), 4096);
        assert!(set_stat_rdev(&mut buf, &LINUX_X86_64_STAT, 0x1a6));
        assert_eq!(u64::from_le_bytes(buf[40..48].try_into().unwrap()), 0x1a6);
        assert!(!write_stat(&mut buf[..100], &LINUX_X86_64_STAT, 0, 0, 0));
    }
}
