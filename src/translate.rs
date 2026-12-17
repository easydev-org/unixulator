//! Linux syscall translation core (backend-agnostic).
//!
//! Each handler receives the guest's syscall args and guest-memory access via the
//! [`Trap`], and returns an [`Action`]. This is the "linux_sysent[]" analogue from
//! FreeBSD's syscall translator: a table from Linux syscall number to a translator.
//!
//! ## File descriptors
//!
//! File syscalls (`openat`/`read`/`write`/`close`/`lseek`) are **translated**, not
//! passed through: the unixulator performs the operation itself and keeps a
//! guest-fd → host-fd map, handing the guest its own small fd numbers. This is the
//! shape a user-space syscall translator must have (Valgrind / user-mode QEMU do the same),
//! and it is exactly the seam the easyos backend reuses — only [`FileSys`] changes
//! (real host fds here; easyrt `FsSession` on easyos).

use crate::trap::{Action, Regs, Trap};
use alloc::collections::BTreeMap;
use alloc::vec::Vec;
use alloc::string::String;
use alloc::vec;

/// Debug tracing — only under the `std` feature (base-linux). In no_std builds the
/// whole guard compiles away. Usage: `trace_msg!(...)` prints if $trace_env is set.
#[cfg(feature = "std")]
macro_rules! trace_on { ($n:expr) => { std::env::var_os($n).is_some() }; }
#[cfg(not(feature = "std"))]
macro_rules! trace_on { ($n:expr) => { false }; }

/// Linux syscall numbers we translate. These are the **x86_64** numbers
/// (`asm/unistd_64.h`) — the target of phase 1. aarch64/riscv64 use *different*
/// numbers (e.g. aarch64 openat=56, read=63; riscv64 follows the generic table), so
/// porting the translate backend to those targets means supplying a per-arch `nr`
/// table here; the `arch` register mapping and the `Trap` seam are already in place.



/// `mmap` flags: MAP_ANONYMOUS means the fd argument is ignored.
const MAP_ANONYMOUS: u64 = 0x20;

/// AT_FDCWD — "path relative to the current working directory".
const AT_FDCWD: i64 = -100;

/// Where the guest's console (fd 1/2) output goes.
pub trait Console {
    fn write(&mut self, fd: u64, buf: &[u8]);
}

/// A plain "write to the supervisor's own stdio" console (base-linux default).
#[cfg(feature="std")]
pub struct HostConsole;

#[cfg(feature="std")]
impl Console for HostConsole {
    fn write(&mut self, fd: u64, buf: &[u8]) {
        // Route guest fd 2 to our stderr, everything else to stdout (keeps stdout
        // clean for pipelines/assertions).
        let hostfd = if fd == 2 { 2 } else { 1 };
        let mut off = 0usize;
        while off < buf.len() {
            let r = unsafe { libc::write(hostfd, buf.as_ptr().add(off) as *const libc::c_void, buf.len() - off) };
            if r <= 0 { break; }
            off += r as usize;
        }
    }
}

/// File-system backend the translator delegates to. base-linux = real host fds;
/// easyos = easyrt FsSession. Kept tiny so both fit.
pub trait FileSys {
    fn open(&mut self, path: &[u8], flags: i32) -> Result<i32, i64>;
    fn read(&mut self, fd: i32, buf: &mut [u8]) -> Result<usize, i64>;
    fn write(&mut self, fd: i32, buf: &[u8]) -> Result<usize, i64>;
    fn close(&mut self, fd: i32) -> Result<(), i64>;
    fn lseek(&mut self, fd: i32, off: i64, whence: i32) -> Result<i64, i64>;
    // default impls below keep no_std backends from having to define everything
    fn pread(&mut self, fd: i32, buf: &mut [u8], off: u64) -> Result<usize, i64> {
        let _ = (fd, buf, off); Err(-38) // -ENOSYS
    }
    fn pwrite(&mut self, fd: i32, buf: &[u8], off: u64) -> Result<usize, i64> {
        let _ = (fd, buf, off); Err(-38)
    }
    /// fstat a fd into the guest's `struct stat` bytes; returns Ok(()) or Err(errno).
    fn fstat(&mut self, fd: i32, out: &mut [u8; 144]) -> Result<(), i64> { let _ = (fd, out); Err(-38) }
    /// stat a path into `struct stat` bytes.
    fn stat(&mut self, path: &[u8], out: &mut [u8; 144]) -> Result<(), i64> { let _ = (path, out); Err(-38) }
    /// list a directory fd into a getdents64 buffer; returns byte count.
    fn getdents(&mut self, fd: i32, buf: &mut [u8]) -> Result<usize, i64> { let _ = (fd, buf); Err(-38) }
    /// dup `old` to a fresh host fd.
    fn dup(&mut self, fd: i32) -> Result<i32, i64> { let _ = fd; Err(-38) }
    /// dup2 old -> new (host fd).
    fn dup2(&mut self, old: i32, new: i32) -> Result<i32, i64> { let _ = (old, new); Err(-38) }
}

#[cfg(feature="std")]
/// Real host file syscalls (base-linux). Falls back to the supervisor's own fds.
/// When `rootfs` is set, every absolute guest path is transparently re-rooted under
/// it (a userspace chroot implemented entirely in the translator — no kernel chroot).
pub struct HostFs {
    pub rootfs: Option<String>,
}

#[cfg(feature="std")]
impl FileSys for HostFs {
    fn open(&mut self, path: &[u8], flags: i32) -> Result<i32, i64> {
        let mapped = remap_path(self.rootfs.as_deref(), path);
        let path = &mapped[..];
        let mut c = vec![0u8; path.len() + 1];
        c[..path.len()].copy_from_slice(path);
        // SAFETY: RUST: NUL-terminated path, valid flags; open(2) copies the string.
        let fd = unsafe { libc::open(c.as_ptr() as *const libc::c_char, flags) };
        if fd < 0 { Err(-(errno() as i64)) } else { Ok(fd) }
    }
    fn read(&mut self, fd: i32, buf: &mut [u8]) -> Result<usize, i64> {
        // SAFETY: RUST: valid fd + our own buffer; read(2) copies up to buf.len().
        let n = unsafe { libc::read(fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len()) };
        if n < 0 { Err(-(errno() as i64)) } else { Ok(n as usize) }
    }
    fn write(&mut self, fd: i32, buf: &[u8]) -> Result<usize, i64> {
        // SAFETY: RUST: valid fd + our own buffer; write(2) copies.
        let n = unsafe { libc::write(fd, buf.as_ptr() as *const libc::c_void, buf.len()) };
        if n < 0 { Err(-(errno() as i64)) } else { Ok(n as usize) }
    }
    fn close(&mut self, fd: i32) -> Result<(), i64> {
        // SAFETY: RUST: closing a host fd we opened.
        let r = unsafe { libc::close(fd) };
        if r < 0 { Err(-(errno() as i64)) } else { Ok(()) }
    }
    fn lseek(&mut self, fd: i32, off: i64, whence: i32) -> Result<i64, i64> {
        // SAFETY: RUST: standard lseek(2) on a valid fd.
        let r = unsafe { libc::lseek(fd, off, whence) };
        if r < 0 { Err(-(errno() as i64)) } else { Ok(r) }
    }
    fn pread(&mut self, fd: i32, buf: &mut [u8], off: u64) -> Result<usize, i64> {
        let r = unsafe { libc::syscall(libc::SYS_pread64, fd, buf.as_mut_ptr(), buf.len(), off) };
        if r < 0 { Err(-(errno() as i64)) } else { Ok(r as usize) }
    }
    fn pwrite(&mut self, fd: i32, buf: &[u8], off: u64) -> Result<usize, i64> {
        let r = unsafe { libc::syscall(libc::SYS_pwrite64, fd, buf.as_ptr(), buf.len(), off) };
        if r < 0 { Err(-(errno() as i64)) } else { Ok(r as usize) }
    }
    fn fstat(&mut self, fd: i32, out: &mut [u8; 144]) -> Result<(), i64> {
        let r = unsafe { libc::syscall(libc::SYS_fstat, fd, out.as_mut_ptr()) };
        if r < 0 { Err(-(errno() as i64)) } else { Ok(()) }
    }
    fn stat(&mut self, path: &[u8], out: &mut [u8; 144]) -> Result<(), i64> {
        let mut c = vec![0u8; path.len() + 1]; c[..path.len()].copy_from_slice(path);
        let r = unsafe { libc::syscall(libc::SYS_newfstatat, libc::AT_FDCWD,
            c.as_ptr() as *const libc::c_char, out.as_mut_ptr(), 0i32) };
        if r < 0 { Err(-(errno() as i64)) } else { Ok(()) }
    }
    fn getdents(&mut self, fd: i32, buf: &mut [u8]) -> Result<usize, i64> {
        let r = unsafe { libc::syscall(libc::SYS_getdents64, fd, buf.as_mut_ptr(), buf.len()) };
        if r < 0 { Err(-(errno() as i64)) } else { Ok(r as usize) }
    }
    fn dup(&mut self, fd: i32) -> Result<i32, i64> {
        let r = unsafe { libc::syscall(libc::SYS_dup, fd) };
        if r < 0 { Err(-(errno() as i64)) } else { Ok(r as i32) }
    }
    fn dup2(&mut self, old: i32, new: i32) -> Result<i32, i64> {
        #[cfg(target_arch = "x86_64")]
        let r = unsafe { libc::syscall(libc::SYS_dup2, old, new) };
        #[cfg(any(target_arch = "aarch64", target_arch = "riscv64"))]
        let r = unsafe { libc::syscall(libc::SYS_dup3, old, new, 0i32) };
        if r < 0 { Err(-(errno() as i64)) } else { Ok(r as i32) }
    }
}


/// Rewrite a rootfs ELF's PT_INTERP so the HOST kernel loads the rootfs's own ld.so
/// (not the host's glibc loader). Returns a cached patched copy path inside
/// /tmp/.uxld. Used for both the initial program and execve() targets when running a
/// distribution rootfs under `--translate --fd-passthrough`.
#[cfg(feature="std")]
pub fn patched_rootfs_exe(prog: &str, rootfs: &str) -> Option<String> {
    use std::os::unix::fs::symlink;
    let data = std::fs::read(prog).ok()?;
    if data.len() < 64 || &data[0..4] != b"\x7fELF" || data[4] != 2 { return None; }
    let e_phoff = u64::from_le_bytes(data[32..40].try_into().ok()?) as usize;
    let e_phentsize = u16::from_le_bytes(data[54..56].try_into().ok()?) as usize;
    let e_phnum = u16::from_le_bytes(data[56..58].try_into().ok()?) as usize;
    let mut interp_off = 0usize; let mut interp_sz = 0usize;
    for i in 0..e_phnum {
        let o = e_phoff + i * e_phentsize;
        if o + 56 > data.len() { break; }
        if u32::from_le_bytes(data[o..o+4].try_into().ok()?) == 3 { // PT_INTERP
            interp_off = u64::from_le_bytes(data[o+8..o+16].try_into().ok()?) as usize;
            interp_sz = u64::from_le_bytes(data[o+32..o+40].try_into().ok()?) as usize;
            break;
        }
    }
    if interp_off == 0 || interp_sz == 0 || interp_off + interp_sz > data.len() { return None; }
    let interp = String::from_utf8_lossy(&data[interp_off..interp_off+interp_sz]).trim_end_matches('\0').to_string();
    if interp.is_empty() { return None; }
    // Resolve the interp inside the rootfs, following absolute symlinks relative to
    // the rootfs (not escaping to the host).
    let rf = rootfs.trim_end_matches('/');
    let mut rel = interp.clone();
    for _ in 0..8 {
        let cand = format!("{}{}", rf, rel);
        match std::fs::read_link(&cand) {
            Ok(t) => {
                let ts = t.to_string_lossy().to_string();
                rel = if ts.starts_with('/') { ts } else {
                    let dir = rel.rsplit_once('/').map(|(d, _)| d).unwrap_or("");
                    format!("{}/{}", dir, ts)
                };
            }
            Err(_) => break,
        }
    }
    let cand = format!("{}{}", rf, rel);
    if !std::path::Path::new(&cand).exists() { return None; }
    let alias_dir = "/tmp/.uxld";
    let _ = std::fs::create_dir_all(alias_dir);
    let alias = format!("{}/ld.so", alias_dir);
    let _ = std::fs::remove_file(&alias);
    symlink(&cand, &alias).ok()?;
    let bytes = alias.as_bytes();
    if bytes.len() + 1 > interp_sz { return None; }
    // Cache patched copy by a simple FNV hash of the program path.
    let mut h: u64 = 0xcbf29ce484222325;
    for &b in prog.as_bytes() { h ^= b as u64; h = h.wrapping_mul(0x100000001b3); }
    let tmp = format!("{}/exe-{:016x}", alias_dir, h);
    if let Ok(meta) = std::fs::metadata(&tmp) {
        if meta.len() == data.len() as u64 { return Some(tmp); }
    }
    let mut d = data.clone();
    for b in d[interp_off..interp_off+interp_sz].iter_mut() { *b = 0; }
    d[interp_off..interp_off+bytes.len()].copy_from_slice(bytes);
    std::fs::write(&tmp, &d).ok()?;
    use std::os::unix::fs::PermissionsExt;
    let _ = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o755));
    Some(tmp)
}

/// Re-root an absolute guest path under `rootfs`, normalising `..` so a guest
/// cannot escape the rootfs. This is a userspace chroot done in the translator
/// (no kernel chroot, no namespaces). Relative paths and paths already inside the
/// rootfs are left alone.
pub fn remap_path(rootfs: Option<&str>, path: &[u8]) -> Vec<u8> {
    let root = match rootfs { Some(r) if !r.is_empty() => r, _ => return path.to_vec() };
    if path.first() != Some(&b'/') {
        return path.to_vec();
    }
    if path.starts_with(root.as_bytes()) {
        return path.to_vec();
    }
    // Normalise "/a/../b" -> "/b" and "/./" -> "/".
    let mut parts: Vec<&[u8]> = Vec::new();
    for seg in path.split(|&b| b == b'/') {
        match seg {
            b"" | b"." => {}
            b".." => { parts.pop(); }
            other => parts.push(other),
        }
    }
    let mut out = Vec::with_capacity(root.len() + path.len() + 1);
    out.extend_from_slice(root.as_bytes());
    for seg in parts {
        out.push(b'/');
        out.extend_from_slice(seg);
    }
    if out.len() == root.len() { out.push(b'/'); }
    out
}


/// Convert Linux amd64 struct stat (144B) -> illumos amd64 struct stat (128B).
/// illumos order: dev@0 ino@8 mode@16 nlink@20 uid@24 gid@28 rdev@32 size@40
/// atim@48 mtim@64 ctim@80 blksize@96 blocks@104 fstype@112.
pub fn linux_stat_to_illumos(lin: &[u8; 144]) -> [u8; 128] {
    let r64 = |o: usize| u64::from_ne_bytes([lin[o],lin[o+1],lin[o+2],lin[o+3],lin[o+4],lin[o+5],lin[o+6],lin[o+7]]);
    let r32 = |o: usize| u32::from_ne_bytes([lin[o],lin[o+1],lin[o+2],lin[o+3]]);
    let mut o = [0u8; 128];
    let p64 = |o: &mut [u8;128], off: usize, v: u64| o[off..off+8].copy_from_slice(&v.to_ne_bytes());
    let p32 = |o: &mut [u8;128], off: usize, v: u32| o[off..off+4].copy_from_slice(&v.to_ne_bytes());
    p64(&mut o, 0,  r64(0));   // st_dev
    p64(&mut o, 8,  r64(8));   // st_ino
    p32(&mut o, 16, r32(24));  // st_mode
    p32(&mut o, 20, r32(16));  // st_nlink (linux u64 -> low32)
    p32(&mut o, 24, r32(28));  // st_uid
    p32(&mut o, 28, r32(32));  // st_gid
    p64(&mut o, 32, r64(40));  // st_rdev
    p64(&mut o, 40, r64(48));  // st_size
    // atim/mtim/ctim: linux 72/88/104 -> illumos 48/64/80
    o[48..64].copy_from_slice(&lin[72..88]);
    o[64..80].copy_from_slice(&lin[88..104]);
    o[80..96].copy_from_slice(&lin[104..120]);
    p64(&mut o, 96, r64(56));  // st_blksize
    p64(&mut o, 104, r64(64)); // st_blocks
    o
}

/// Convert a Linux amd64 `struct stat` (144 bytes) into a FreeBSD amd64 `struct stat`
/// layout (216 bytes). ld.so/libc read st_size at FreeBSD offset 0x70, not Linux 0x30,
/// so a raw Linux stat makes ld.so compute wrong mmap sizes. Linux offsets: dev0 ino8
/// nlink16 mode24 uid28 gid32 rdev40 size48 blksize56 blocks64. FreeBSD offsets: dev0
/// ino8 nlink16 mode24(16) bsdflags26 uid28 gid32 rdev40 atim48 mtim64 ctim80
/// birthtim96 size112 blocks120 blksize128(32) flags132 gen136.
pub fn linux_stat_to_freebsd(lin: &[u8; 144]) -> [u8; 216] {
    let r64 = |o: usize| u64::from_ne_bytes([lin[o],lin[o+1],lin[o+2],lin[o+3],lin[o+4],lin[o+5],lin[o+6],lin[o+7]]);
    let r32 = |o: usize| u32::from_ne_bytes([lin[o],lin[o+1],lin[o+2],lin[o+3]]);
    let mut o = [0u8; 216];
    let put64 = |o: &mut [u8;216], off: usize, v: u64| o[off..off+8].copy_from_slice(&v.to_ne_bytes());
    let put32 = |o: &mut [u8;216], off: usize, v: u32| o[off..off+4].copy_from_slice(&v.to_ne_bytes());
    put64(&mut o, 0,  r64(0));   // st_dev
    put64(&mut o, 8,  r64(8));   // st_ino
    put64(&mut o, 16, r64(16));  // st_nlink
    put32(&mut o, 24, r32(24) & 0xffff); // st_mode (u16)
    put32(&mut o, 28, r32(28));  // st_uid
    put32(&mut o, 32, r32(32));  // st_gid
    put64(&mut o, 40, r64(40));  // st_rdev
    // atim/mtim/ctim: Linux 72/88/104 -> FreeBSD 48/64/80 (copy 16 bytes each)
    o[48..64].copy_from_slice(&lin[72..88]);
    o[64..80].copy_from_slice(&lin[88..104]);
    o[80..96].copy_from_slice(&lin[104..120]);
    put64(&mut o, 112, r64(48)); // st_size
    put64(&mut o, 120, r64(64)); // st_blocks
    put32(&mut o, 128, r32(56) as u32); // st_blksize
    o
}


/// Convert a Linux amd64 `struct stat` (144 bytes) into an OpenBSD amd64 `struct stat`
/// (128 bytes). OpenBSD puts st_mode FIRST (offset 0), unlike FreeBSD/Linux.
pub fn linux_stat_to_openbsd(lin: &[u8; 144]) -> [u8; 128] {
    let r64 = |o: usize| u64::from_ne_bytes([lin[o],lin[o+1],lin[o+2],lin[o+3],lin[o+4],lin[o+5],lin[o+6],lin[o+7]]);
    let r32 = |o: usize| u32::from_ne_bytes([lin[o],lin[o+1],lin[o+2],lin[o+3]]);
    let mut o = [0u8; 128];
    let p64 = |o: &mut [u8;128], off: usize, v: u64| o[off..off+8].copy_from_slice(&v.to_ne_bytes());
    let p32 = |o: &mut [u8;128], off: usize, v: u32| o[off..off+4].copy_from_slice(&v.to_ne_bytes());
    p32(&mut o, 0,  r32(24)); // st_mode
    p32(&mut o, 4,  r32(0) as u32);  // st_dev (linux dev at 0 is u64; take low 32)
    p64(&mut o, 8,  r64(8));  // st_ino
    p32(&mut o, 16, r32(16)); // st_nlink (linux u64 -> low32)
    p32(&mut o, 20, r32(28)); // st_uid
    p32(&mut o, 24, r32(32)); // st_gid
    // rdev: linux 40 u64 -> openbsd 28 (as u64? from layout rdev=28, but 28+8=36 overlaps uid/gid; likely u32 at 28)
    p32(&mut o, 28, r32(40));
    o[48..64].copy_from_slice(&lin[72..88]);  // atim
    o[64..80].copy_from_slice(&lin[88..104]); // mtim
    o[80..96].copy_from_slice(&lin[104..120]);// ctim
    p64(&mut o, 88, r64(48)); // st_size
    p64(&mut o, 96, r64(64)); // st_blocks
    p32(&mut o, 104, r32(56)); // st_blksize
    o
}
/// Translate FreeBSD open(2) flags to Linux flags. The access mode (low 2 bits),
/// O_CREAT(0x200), O_TRUNC(0x400), O_APPEND(0x8) coincide. The dangerous one is
/// FreeBSD O_VERIFY(0x200000), which collides with Linux O_PATH(0x200000) and would
/// make the fd unreadable (pread -> EBADF); strip FreeBSD-only bits and keep the
/// Linux-known ones. (0x100000 O_CLOEXEC / 0x80000 O_DIRECTORY also match.)
pub fn freebsd_open_flags_to_linux(flags: i32) -> i32 {
    // FreeBSD O_*  -> Linux O_* (different bit values):
    //   ACCMODE 0x3 keep; NONBLOCK 0x4->0x800; APPEND 0x8->0x400;
    //   NOFOLLOW 0x100->0x20000; CREAT 0x200->0x40; TRUNC 0x400->0x200;
    //   EXCL 0x800->0x80; DIRECTORY 0x20000->0x10000; CLOEXEC 0x100000->0x80000.
    // FreeBSD O_VERIFY(0x200000) collides with Linux O_PATH(0x200000) and would make
    // the fd unreadable, so it is dropped. SHLOCK/EXLOCK/EXEC are dropped too.
    let mut l = flags & 0x3;
    if flags & 0x4   != 0 { l |= 0x800; }
    if flags & 0x8   != 0 { l |= 0x400; }
    if flags & 0x100 != 0 { l |= 0x20000; }
    if flags & 0x200 != 0 { l |= 0x40; }
    if flags & 0x400 != 0 { l |= 0x200; }
    if flags & 0x800 != 0 { l |= 0x80; }
    if flags & 0x20000 != 0 { l |= 0x10000; }
    if flags & 0x100000 != 0 { l |= 0x80000; }
    l
}

/// Translate illumos/Solaris open(2) flags to Linux flags. illumos uses DIFFERENT
/// bit values from Linux: O_CREAT=0x100 (Linux 0x40), O_TRUNC=0x200 (same),
/// O_EXCL=0x400 (Linux 0x80), O_APPEND=0x08 (Linux 0x400), O_NONBLOCK=0x80 (Linux
/// 0x800), O_DSYNC=0x40 (Linux 0x1000), O_SYNC=0x10 (Linux 0x101000), O_NOFOLLOW
/// =0x20000 (same), O_DIRECTORY=0x1000000 (Linux 0x10000), O_NOCTTY=0x800 (Linux
/// 0x100). Without this, a creat/trunc open is misread and the file never appears
/// (sort's temp-file reopen failed with ENOENT).
pub fn illumos_open_flags_to_linux(flags: i32) -> i32 {
    let mut l = flags & 0x3; // O_RDONLY/WRONLY/RDWR coincide
    if flags & 0x08    != 0 { l |= 0x400; }    // O_APPEND
    if flags & 0x10    != 0 { l |= 0x101000; } // O_SYNC
    if flags & 0x40    != 0 { l |= 0x1000; }   // O_DSYNC
    if flags & 0x80    != 0 { l |= 0x800; }    // O_NONBLOCK
    if flags & 0x100   != 0 { l |= 0x40; }     // O_CREAT
    if flags & 0x200   != 0 { l |= 0x200; }    // O_TRUNC
    if flags & 0x400   != 0 { l |= 0x80; }     // O_EXCL
    if flags & 0x800   != 0 { l |= 0x100; }    // O_NOCTTY
    if flags & 0x20000 != 0 { l |= 0x20000; }  // O_NOFOLLOW
    if flags & 0x1000000 != 0 { l |= 0x10000; }// O_DIRECTORY
    l
}

#[cfg(feature="std")]
fn errno() -> i32 {
    // Read errno directly (no std::io::Error). errno is a per-thread C int; the
    // libc crate exposes __errno_location on Linux/glibc+musl. This keeps the core
    // free of std for the easyos (no_std) backend port.
    unsafe { *libc::__errno_location() }.abs()
}

/// The translation state: guest-fd table + console + fs backend.
/// Counts illumos getsetcontext(SETUSTACK) calls; the base-linux backend reads it to
/// arm one-shot single-stepping that pinpoints the first null-jump after TLS setup.
pub static ILL_SETUSTACK_HITS: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);
pub static ILL_W1_HITS: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);
pub static ILL_UNLINK_HITS: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);

pub struct Linuxulator<C: Console, F: FileSys> {
    pub console: C,
    pub fs: F,
    /// guest fd number -> host fd. Guest fds are allocated from `first_guest_fd`.
    fds: BTreeMap<u64, i32>,
    /// native mode (base-linux): guest is a real Linux process, pass syscalls through
    /// and only intercept exit. false = full fd/ABI translation (easyos backend).
    native: bool,
    /// The guest OS ABI (syscall-number table + errno mapping). Defaults to Linux.
    guest: &'static dyn crate::guest::GuestAbi,
    /// Optional userspace rootfs prefix (absolute guest paths are re-rooted here).
    pub rootfs: Option<String>,
    /// When true the host kernel owns all fds (base-linux): open/dup/pipe/fork all
    /// Pass through so the tracee's fd table stays consistent across fork/exec. Only
    /// absolute-path re-rooting is done here. Needed to run distro shells (`sh -c 'a|b'`).
    pub fd_passthrough: bool,
}

impl<C: Console, F: FileSys> Linuxulator<C, F> {
    pub fn new(console: C, fs: F) -> Self {
        Linuxulator { console, fs, fds: BTreeMap::new(), native: false, guest: &crate::guest::linux::Linux, rootfs: None, fd_passthrough: false }
    }

    /// Base-linux mode: the guest runs natively; only `exit` is intercepted. Use this
    /// when the guest is a real Linux process (ptrace backend on a Linux host).
    pub fn new_native(console: C, fs: F) -> Self {
        Linuxulator { console, fs, fds: BTreeMap::new(), native: true, guest: &crate::guest::linux::Linux, rootfs: None, fd_passthrough: false }
    }

    /// Resolve a guest fd to a host fd. The standard fds 0/1/2 pass straight
    /// through (the guest shares the supervisor's stdio); everything else goes via
    /// the guest->host map populated by openat/pipe/etc.
    fn host_fd(&self, gfd: u64) -> Option<i32> {
        if gfd <= 2 { Some(gfd as i32) } else { self.fds.get(&gfd).copied() }
    }

    /// Select the guest OS ABI (syscall table + errno). Default Linux.
    pub fn set_guest(&mut self, g: &'static dyn crate::guest::GuestAbi) { self.guest = g; }

    /// Debug: number of mapped guest fds (easyos/no_std tracing).
    pub fn dbg_fd_count(&self) -> usize { self.fds.len() }

    fn map_in(&mut self, host_fd: i32) -> u64 {
        // Allocate the lowest free guest fd >= 3, like a real kernel (POSIX fd
        // reuse). Guests rely on this: after close(3), the next open gets 3, and
        // dup2/fcntl(F_DUPFD) semantics depend on it.
        let mut g = 3u64;
        while self.fds.contains_key(&g) { g += 1; }
        self.fds.insert(g, host_fd);
        g
    }

    /// Re-root an absolute guest path under self.rootfs (userspace chroot). No-op if
    /// rootfs is unset or the path is relative.
    fn reroot(&self, path: &[u8]) -> Vec<u8> { remap_path(self.rootfs.as_deref(), path) }

    /// Convert a Linux amd64 `struct stat` (144B) into the guest ABI's layout.
    /// Most guests share the Linux layout (Linux itself, NetBSD is close); FreeBSD,
    /// OpenBSD and illumos differ and need explicit field remapping.
    fn stat_bytes(&self, st: &[u8; 144]) -> Vec<u8> {
        let n = self.guest.name();
        if n.eq_ignore_ascii_case("freebsd") {
            linux_stat_to_freebsd(st).to_vec()
        } else if n.eq_ignore_ascii_case("openbsd") {
            linux_stat_to_openbsd(st).to_vec()
        } else if n.eq_ignore_ascii_case("illumos") {
            linux_stat_to_illumos(st).to_vec()
        } else {
            st.to_vec()
        }
    }

    /// Read a NUL-terminated path from guest memory (bounded).
    fn read_path<T: Trap>(trap: &mut T, addr: u64) -> Vec<u8> {
        let mut out = Vec::new();
        let mut chunk = [0u8; 256];
        loop {
            let got = trap.read_mem(addr + out.len() as u64, &mut chunk);
            if got == 0 {
                break;
            }
            for &b in &chunk[..got] {
                if b == 0 {
                    return out;
                }
                out.push(b);
                if out.len() >= 4096 {
                    return out;
                }
            }
        }
        out
    }

    /// The full translation table, invoked at every guest syscall entry.
    ///
    /// Any syscall we do not translate is `Pass`ed through to the host kernel, so a
    /// guest only breaks on features we have not implemented yet.
    pub fn translate<T: Trap>(&mut self, trap: &mut T, regs: &mut Regs) -> Action {
        // Two modes:
        //  * native (base-linux default): the guest IS a native Linux process, so its
        //    fds, address space (mmap), dynamic linker and clock are the kernel's own.
        //    We only intercept `exit` (to record the code) and otherwise pass through.
        //    This runs ANY Linux binary the host kernel can run — static or dynamic,
        //    python, git, ... — because nothing is second-guessed.
        //  * translate: full fd-table + ABI emulation, for the easyos backend where
        //    there is NO Linux kernel underneath and every syscall must be served by
        //    the supervisor (open/read/mmap/dup/... all synthesised).
        if self.native {
            let _ = regs;
            return Action::Pass;
        }
        // fd-passthrough (base-linux translate): the kernel owns every fd so fork/
        // exec/pipe stay consistent. We only re-root absolute paths for open/openat
        // (writing the re-rooted path into guest stack scratch and rewriting the arg).
        if self.fd_passthrough {
            let op = self.guest.op(regs.nr);
            if trace_on!("UX_FDP") { #[cfg(feature="std")] eprintln!("[fdp] nr={:#x} op={:?} a0={:#x} a1={:#x} sp={:#x}", regs.nr, op, regs.a[0], regs.a[1], regs.sp); }
            let reroot_arg = |trap: &mut T, regs: &mut Regs, argi: usize| {
                let ptr = regs.a[argi];
                let p = Self::read_path(trap, ptr);
                if p.first() == Some(&b'/') {
                    let mut m = self.reroot(&p);
                    // Execve of a rootfs binary: point at a copy whose PT_INTERP is the
                    // rootfs's own ld.so (the host kernel would otherwise load the
                    // host glibc loader for a foreign distro's libc).
                    #[cfg(feature="std")]
                    if op == Some(Op::Execve) {
                        if let Some(ref rf) = self.rootfs {
                            let ps = String::from_utf8_lossy(&p).to_string();
                            let real = if ps.starts_with(rf.as_str()) { ps } else {
                                format!("{}{}", rf.trim_end_matches('/'), ps)
                            };
                            if let Some(patched) = patched_rootfs_exe(&real, rf) {
                                m = patched.into_bytes();
                            }
                        }
                    }
                    if trace_on!("UX_RR") { #[cfg(feature="std")] eprintln!("[rr] op arg{} path={} -> {}", argi, String::from_utf8_lossy(&p), String::from_utf8_lossy(&m)); }
                    // Scratch below guest sp. Try progressively lower offsets: a freshly
                    // exec'd child may have a shallower stack where sp-0x800 is still above
                    // the mapped region; scanning down finds a writable slot.
                    let mut z = m.clone(); z.push(0);
                    let base = regs.sp & !0xf;
                    for off in [0x10000u64, 0x20000, 0x40000, 0x800, 0x1000, 0x2000, 0x4000, 0x8000] {
                        let scratch = base.wrapping_sub(off);
                        if trap.write_mem(scratch, &z) == z.len() {
                            let mut rb = vec![0u8; z.len()];
                            if trap.read_mem(scratch, &mut rb) == z.len() && rb == z {
                                regs.a[argi] = scratch;
                                break;
                            }
                        }
                    }
                }
            };
            use crate::guest::Op;
            let (changed, argi) = match op {
                Some(Op::Open) => (true, 0),
                Some(Op::OpenAt) => (true, 1),
                Some(Op::Stat) => (true, 0),        // stat(path,buf)/lstat(path,buf)
                Some(Op::Chdir) => (true, 0),       // chdir(path)
                Some(Op::Execve) => (true, 0),      // execve(path,...)
                Some(Op::Newfstatat) => (true, 1),  // newfstatat(dirfd,path,buf,flags)
                _ => (false, 0),
            };
            if changed {
                reroot_arg(trap, regs, argi);
                return Action::Rewrite(regs.a);
            }
            return Action::Pass;
        }
        // Map the guest's syscall number to a semantic Op via its ABI table; unknown
        // numbers become Passthrough. The same core then serves every Unix guest.
        let op = self.guest.op(regs.nr).unwrap_or(crate::guest::Op::Passthrough);
        if trace_on!("LU_TRACE") { #[cfg(feature="std")] eprintln!("[ux] nr={:#x} op={:?}", regs.nr, op); }
        match op {
            crate::guest::Op::Write => {
                let gfd = regs.a[0];
                if gfd == 1 { ILL_W1_HITS.fetch_add(1, core::sync::atomic::Ordering::Relaxed); }
                let ptr = regs.a[1];
                let len = regs.a[2] as usize;
                let mut cap = vec![0u8; len.min(64 * 1024)];
                let got = trap.read_mem(ptr, &mut cap);
                if trace_on!("LU_TRACE") { #[cfg(feature="std")] eprintln!("[ux] WRITE fd={} ptr={:#x} len={} got={}", gfd, ptr, len, got); }
                // fd 1/2 -> console; any file fd -> the mapped host fd.
                if gfd == 1 || gfd == 2 {
                    self.console.write(gfd, &cap[..got]);
                    Action::Return(len as u64)
                } else if let Some(&hfd) = self.fds.get(&gfd) {
                    match self.fs.write(hfd, &cap[..got]) {
                        Ok(n) => Action::Return(n as u64),
                        Err(e) => Action::Return(e as u64),
                    }
                } else {
                    Action::Return((-9i64) as u64) // -EBADF
                }
            }
            crate::guest::Op::Read => {
                let gfd = regs.a[0];
                let ptr = regs.a[1];
                let len = regs.a[2] as usize;
                match self.host_fd(gfd) {
                    Some(hfd) => {
                        let want = len.min(1 << 20);
                        let mut buf = vec![0u8; want];
                        match self.fs.read(hfd, &mut buf) {
                            Ok(n) => {
                                trap.write_mem(ptr, &buf[..n]);
                                Action::Return(n as u64)
                            }
                            Err(e) => Action::Return(e as u64),
                        }
                    }
                    None => Action::Return((-9i64) as u64), // -EBADF
                }
            }
            crate::guest::Op::Open => {
                // open(path, flags, mode) == openat(AT_FDCWD, path, flags, mode).
                let path_ptr = regs.a[0];
                let mut flags = regs.a[1] as i32;
                if self.guest.name().eq_ignore_ascii_case("freebsd") { flags = freebsd_open_flags_to_linux(flags); }
                if self.guest.name().eq_ignore_ascii_case("illumos") { flags = illumos_open_flags_to_linux(flags); }
                let path = Self::read_path(trap, path_ptr);
                if trace_on!("UX_OPEN") { #[cfg(feature="std")] eprintln!("[open] ptr={:#x} fl={:#x} {}", path_ptr, flags, String::from_utf8_lossy(&path)); }
                let r = self.fs.open(&path, flags);
                match r {
                    Ok(hfd) => Action::Return(self.map_in(hfd)),
                    Err(e) => Action::Return(e as u64),
                }
            }
            crate::guest::Op::OpenAt => {
                let dirfd = regs.a[0] as i64;
                let path_ptr = regs.a[1];
                let mut flags = regs.a[2] as i32;
                if self.guest.name().eq_ignore_ascii_case("freebsd") { flags = freebsd_open_flags_to_linux(flags); }
                if self.guest.name().eq_ignore_ascii_case("illumos") { flags = illumos_open_flags_to_linux(flags); }
                let path0 = Self::read_path(trap, path_ptr);
                let path = self.reroot(&path0);
                if trace_on!("UX_OPEN") { #[cfg(feature="std")] eprintln!("[openat] dirfd={} {} -> {}", dirfd, String::from_utf8_lossy(&path0), String::from_utf8_lossy(&path)); }
                // Only absolute paths + AT_FDCWD are handled for now; relative dirfd
                // resolution is a later step.
                let _ = dirfd;
                if !path0.starts_with(b"/") && dirfd != AT_FDCWD {
                    return Action::Return((-2i64) as u64); // -ENOENT
                }
                // Mask out O_LARGEFILE etc. is unnecessary: base-linux host == Linux.
                match self.fs.open(&path, flags) {
                    Ok(hfd) => {
                        let g = self.map_in(hfd);
                        Action::Return(g)
                    }
                    Err(e) => Action::Return(e as u64),
                }
            }
            crate::guest::Op::Close => {
                let gfd = regs.a[0];
                match self.fds.remove(&gfd) {
                    Some(hfd) => match self.fs.close(hfd) {
                        Ok(()) => Action::Return(0),
                        Err(e) => Action::Return(e as u64),
                    },
                    None => Action::Return((-9i64) as u64), // -EBADF
                }
            }
            crate::guest::Op::Lseek => {
                let gfd = regs.a[0];
                let off = regs.a[1] as i64;
                let whence = regs.a[2] as i32;
                match self.host_fd(gfd) {
                    Some(hfd) => match self.fs.lseek(hfd, off, whence) {
                        Ok(r) => Action::Return(r as u64),
                        Err(e) => Action::Return(e as u64),
                    },
                    None => Action::Return((-9i64) as u64),
                }
            }
            // FreeBSD sysarch(165): op in a0 (AMD64_SET_FSBASE=129 on amd64), pointer to
            // the value in a1. Translate to the guest's own Linux arch_prctl(158,
            // ARCH_SET_FS=0x1002, value) via Action::Rewrite — arch_prctl only affects
            // the calling task's %fs base, so the GUEST (not the supervisor) must run it.
            crate::guest::Op::Sysarch => {
                const AMD64_SET_FSBASE: u64 = 129;
                const ARCH_SET_FS: u64 = 0x1002;
                let op = regs.a[0];
                if op == AMD64_SET_FSBASE {
                    let mut b = [0u8; 8];
                    trap.read_mem(regs.a[1], &mut b);
                    let fsbase = u64::from_ne_bytes(b);
                    // rewrite into arch_prctl(ARCH_SET_FS, fsbase): nr=158 a0=0x1002 a1=fsbase
                    Action::Syscall(158, [ARCH_SET_FS, fsbase, 0, 0, 0, 0])
                } else {
                    Action::Return(0)
                }
            }
            // Identity calls: re-issue as the Linux syscall of the same meaning so the
            // guest's own kernel answers (FreeBSD getpid=20 vs Linux getpid=39, etc.).
            // FreeBSD thr_new(455): thrparam* in a0. struct thrparam (amd64):
            //   start_func(0) arg(8) stack_base(16) stack_size(24) tls_base(32)
            //   tls_size(40) child_tid(48) parent_tid(56)
            // Map to Linux clone with the child started at start_func(arg), stack top =
            // stack_base+stack_size, and %fs = tls_base (Go's TLS).
            // NetBSD __sysctl(202):(name*, namelen, old, oldlenp*, new, newlen).
            // The runtime queries CTL_HW{HW_NCPUONLINE, HW_NCPU, HW_PAGESIZE}; answer
            // with sane values (1 CPU, 4096 page) and write back the size.
            // DragonFly set_tls_area(which=0, tls_info*, size): tls_info[0] = TLS base.
            // umtx sleep/wakeup -> Linux futex (WAIT would block without real peer
            // waker; return -ETIMEDOUT=110 so the runtime rechecks, like FreeBSD).
            crate::guest::Op::UmtxSleep => Action::Return((-35i64) as u64), // DragonFly EAGAIN
            crate::guest::Op::UmtxWake => Action::Syscall(202, [regs.a[0], 0x81, regs.a[1], 0, 0, 0]),
            crate::guest::Op::SettlsInfo => {
                let mut b = [0u8; 8];
                trap.read_mem(regs.a[1], &mut b); // a1 = tls_info ptr
                let base = u64::from_ne_bytes(b);
                Action::Syscall(158, [0x1002, base, 0, 0, 0, 0])
            }
            crate::guest::Op::Sysctl => {
                let name_ptr = regs.a[0]; let namelen = regs.a[1];
                let old = regs.a[2]; let oldlenp = regs.a[3];
                let mut mib = [0u32; 2];
                let mut raw = [0u8; 8];
                trap.read_mem(name_ptr, &mut raw[..(namelen as usize * 4).min(8)]);
                for i in 0..2 { mib[i] = u32::from_ne_bytes([raw[i*4],raw[i*4+1],raw[i*4+2],raw[i*4+3]]); }
                // KERN_ARND (CTL_KERN=1, KERN_ARND=24): fill old with *oldlenp random
                // bytes; libc's arc4random uses this. Without it the RNG buffer is
                // left as arith-0 and later pointer math corrupts (jemalloc crash).
                // KERN_ARND: FreeBSD=24, NetBSD=81. Provide random bytes.
                let arnd = if self.guest.name().eq_ignore_ascii_case("netbsd") { 81 } else { 24 };
                if mib[0] == 1 && mib[1] == arnd {
                    let mut l = [0u8; 8];
                    trap.read_mem(oldlenp, &mut l);
                    let want = u64::from_ne_bytes(l) as usize;
                    let n = want.min(256);
                    let mut rnd = [0u8; 256];
                    // cheap xorshift PRNG seeded from a monotonic counter (sufficient
                    // for arc4random seeding in a compat layer)
                    let mut x: u64 = 0x9e3779b97f4a7c15u64 ^ (&rnd as *const _ as u64);
                    for b in rnd[..n].iter_mut() { x ^= x << 13; x ^= x >> 7; x ^= x << 17; *b = x as u8; }
                    trap.write_mem(old, &rnd[..n]);
                    return Action::Return(0);
                }
                if mib[0] == 1 && mib[1] == 41 { // KERN_USRSTACK / version-ish: leave 0
                    return Action::Return(0);
                }
                // CTL_HW=6: HW_NCPU(3)=1, HW_NCPUONLINE(16)=1, HW_PAGESIZE(7)=4096,
                // HW_PHYSMEM(5)/HW_REALMEM(12)=256MiB.
                let val: u64 = if mib[0] == 6 {
                    match mib[1] { 3 | 16 => 1, 7 => 4096, 5 | 12 => 256*1024*1024, _ => 1 }
                } else { 0 };
                if old != 0 {
                    trap.write_mem(old, &(val as u32).to_ne_bytes());
                }
                let sz = 4u64;
                trap.write_mem(oldlenp, &sz.to_ne_bytes());
                Action::Return(0)
            }
            crate::guest::Op::LwpCreateDf => {
                // DragonFly lwp_create(495): lwpparams{start_func@0, arg@8, stack@16}.
                // lwp_start reads m from RDI and calls settls itself, so this is the
                // same shape as FreeBSD thr_new; stack is already the top.
                let mut p = [0u8; 48];
                trap.read_mem(regs.a[0], &mut p);
                let rd = |o: usize| u64::from_ne_bytes([p[o],p[o+1],p[o+2],p[o+3],p[o+4],p[o+5],p[o+6],p[o+7]]);
                Action::ThreadCreate { entry: rd(0), arg: rd(8), stack_top: rd(16), tls: 0 }
            }
            crate::guest::Op::LwpCreate => {
                // NetBSD _lwp_create(309): read the ucontext mcontext __gregs.
                // Empirically (dumped): rip@+0xe0 (=lwp_tramp), fn R12@+0x78,
                // rsp@+0xf8, mp R8@+0x58, g R9@+0x60. lwp_tramp uses R8/R9/R12.
                let uc = regs.a[0];
                let mut b = [0u8; 0x100];
                trap.read_mem(uc, &mut b);
                let rd = |o: usize| u64::from_ne_bytes([b[o],b[o+1],b[o+2],b[o+3],b[o+4],b[o+5],b[o+6],b[o+7]]);
                Action::ThreadCreateRegs {
                    entry: rd(0xe0), rsp: rd(0xf8),
                    r8: rd(0x58), r9: rd(0x60), r12: rd(0x78), tls: 0,
                }
            }
            crate::guest::Op::SetFs => Action::SetFs(regs.a[0]),
            crate::guest::Op::ThreadCreatePriv =>
                Action::ThreadCreate { entry: regs.a[0], arg: regs.a[1], stack_top: regs.a[2], tls: regs.a[3] },
            crate::guest::Op::Settls => {
                // netbsd _lwp_setprivate(ptr): %fs base = ptr. arch_prctl(SET_FS).
                // Use SyscallN(argc=2) so R8/R9 (mp/g held across settls by lwp_tramp)
                // are NOT clobbered.
                Action::SyscallN(158, 2, [0x1002, regs.a[0], 0, 0, 0, 0])
            }
            crate::guest::Op::ThrNew => {
                let mut p = [0u8; 64];
                trap.read_mem(regs.a[0], &mut p);
                let rd = |o: usize| u64::from_ne_bytes([p[o], p[o+1], p[o+2], p[o+3], p[o+4], p[o+5], p[o+6], p[o+7]]);
                let start = rd(0); let arg = rd(8);
                let stack_base = rd(16); let stack_size = rd(24);
                let tls = rd(32);
                Action::ThreadCreate { entry: start, arg, stack_top: stack_base + stack_size, tls }
            }
            // _umtx_op(obj, op, val, uaddr1, ut): translate WAIT/WAKE to Linux futex.
            // FreeBSD ops: WAIT_UINT_PRIVATE=2, WAKE_PRIVATE=3 (see os_freebsd.go).
            crate::guest::Op::Umtx => Action::Umtx(regs.a[0], regs.a[1], regs.a[2], regs.a[3]),
            crate::guest::Op::IndirectSyscall => {
                // BSD __syscall(nr, a1..a5): re-dispatch a[0] with args shifted down.
                let real_nr = regs.a[0];
                let mut r2 = Regs { nr: real_nr, a: [regs.a[1], regs.a[2], regs.a[3], regs.a[4], regs.a[5], 0], arg4_alt: regs.a[4], ret: 0, sp: regs.sp, rip: regs.rip };
                // Only handle the case where the target is one we translate; recurse.
                // Avoid infinite recursion if a[0]==198.
                if real_nr == regs.nr { Action::Return((-38i64) as u64) }
                else { self.translate(trap, &mut r2) }
            }
            crate::guest::Op::Getpid => Action::Syscall(39, [0; 6]),
            crate::guest::Op::Systeminfo => {
                // illumos systeminfo(cmd, buf, len). Return NUL-terminated strings for the
                // architecture/ISA queries the rtld wants; 0 for other cmds.
                let cmd = regs.a[0]; let buf = regs.a[1]; let len = regs.a[2] as usize;
                let s: &[u8] = match cmd {
                    5 | 6 | 7 => b"amd64\x00".as_slice(),
                    1 => b"SunOS\x00".as_slice(),
                    8 => b"i86pc\x00".as_slice(),
                    3 => b"5.11\x00".as_slice(),
                    _ => b"\x00".as_slice(),
                };
                let n = s.len().min(len);
                if buf != 0 && n > 0 { trap.write_mem(buf, &s[..n]); }
                Action::Return(n as u64)
            }
            crate::guest::Op::Mprotect => {
                let mut prot = regs.a[2];
                // illumos/libc may mprotect(PROT_EXEC) expecting exec implies read; Linux
                // PROT_EXEC alone is not readable (x86 needs read for exec anyway). Add READ.
                if self.guest.name().eq_ignore_ascii_case("illumos") && prot & 0x4 != 0 { prot |= 0x1; }
                Action::Syscall(10, [regs.a[0], regs.a[1], prot, regs.a[3], regs.a[4], regs.a[5]])
            }      // Linux mprotect
            crate::guest::Op::Memcntl => Action::Return(0),
            crate::guest::Op::Sysconfig => {
                // illumos sysconfig(name) -> scalar. Without it ENOSYS makes sort think
                // phys mem is 0 and external-sort everything. Give 256 MiB.
                let name = regs.a[0];
                let pagesize: u64 = 4096;
                let pages: u64 = (256u64 * 1024 * 1024) / pagesize;
                let v: u64 = match name {
                    6 => pagesize,        // _CONFIG_PAGESIZE
                    26 => pages,          // _CONFIG_PHYS_PAGES
                    27 => pages,          // _CONFIG_AVPHYS_PAGES
                    7 => 100,             // _CONFIG_CLK_TCK
                    11 | 12 => 1,         // _CONFIG_NPROC_CONF/ONLN
                    _ => 0,
                };
                Action::Return(v)
            }

            crate::guest::Op::LwpCondBroadcast => Action::Return(0),
            crate::guest::Op::Schedctl => Action::Return((-1i64) as u64),
            crate::guest::Op::GetcontextN => {
                // NetBSD getcontext(307) fills a ucontext; setcontext(308) restores one
                // (we no-op it — signal return is handled by the trampoline).
                if regs.nr == 307 { Action::GetcontextFill(regs.a[0]) } else { Action::Return(0) }
            }
            crate::guest::Op::Getsetcontext => {
                // getsetcontext(flag, arg). libc_init calls GETCONTEXT(&uc) to read the
                // stack bounds (uc_stack) and signal mask before curthread is established.
                // We synthesise a sane ucontext_t: uc_stack = the guest's stack, empty
                // sigmask, and gregs = the current regs (with %fs base if known). SETCONTEXT
                // is a no-op (we never restore a context ourselves).
                let flag = regs.a[0];
                let arg = regs.a[1];
                if trace_on!("UX_CTX") { #[cfg(feature="std")] eprintln!("[ctx] flag={} arg={:#x} sp={:#x} rip={:#x}", flag, arg, regs.sp, regs.rip); }
                match flag {
                    0 | 4 => { // GETCONTEXT / GETCONTEXT_EXTD
                        let sp = regs.sp;
                        // ucontext_t (amd64 illumos):
                        //   uc_flags   @0   u64
                        //   uc_link    @8   ptr
                        //   uc_sigmask @16  (4 x u32)
                        //   uc_stack   @32  {ss_sp, ss_size, ss_flags}
                        //   uc_mcontext@56  {gregs[28], fpregs}
                        // sizeof(ucontext_t) on illumos/amd64 is 0x348 (840): flags8+
                        // link8+sigmask16+stack24+mcontext(gregs 224 + fpregs 520)+
                        // filler 24+xsave8+filler1 8. Writing MORE than this overflows
                        // the caller's stack ucontext_t and smashes saved return
                        // addresses (was 1024 -> corrupted RIP to 0x134f6b).
                        let mut uc = vec![0u8; 0x348];
                        uc[0..8].copy_from_slice(&(0x1u64 | 0x2u64).to_le_bytes()); // UC_SIGMASK|UC_STACK
                        // uc_stack: the main thread's stack is the Linux-provided
                        // [stack bottom, initial sp]. Report a window that stays inside it.
                        let stk_top = sp;
                        let stk_sz: u64 = 8 * 1024 * 1024;
                        uc[32..40].copy_from_slice(&(stk_top - stk_sz).to_le_bytes()); // ss_sp
                        uc[40..48].copy_from_slice(&stk_sz.to_le_bytes());              // ss_size
                        uc[48..52].copy_from_slice(&0u32.to_le_bytes());                // ss_flags
                        // gregs at offset 56: index i -> 56 + i*8. Populate the ones libc
                        // may read back (rsp/rbp/rip).
                        let greg = |i: usize, v: u64, b: &mut [u8]| {
                            b[56 + i*8 .. 56 + i*8 + 8].copy_from_slice(&v.to_le_bytes());
                        };
                        greg(20, sp, &mut uc);                 // REG_RSP
                        greg(17, regs.rip, &mut uc);           // REG_RIP (the instruction after syscall)
                        greg(8, regs.a[0], &mut uc);           // REG_RDI
                        greg(9, regs.a[1], &mut uc);           // REG_RSI
                        greg(12, regs.a[2], &mut uc);          // REG_RDX
                        greg(5, regs.a[3], &mut uc);           // REG_R10
                        greg(7, regs.a[4], &mut uc);           // REG_R8
                        greg(6, regs.a[5], &mut uc);           // REG_R9
                        if arg != 0 { trap.write_mem(arg, &uc); }
                        Action::Return(0)
                    }
                    2 => { // GETUSTACK: write a NULL caddr_t (no altstack).
                        if arg != 0 { trap.write_mem(arg, &0u64.to_le_bytes()); }
                        Action::Return(0)
                    }
                    // SETCONTEXT(1) / SETUSTACK(3): success no-op.
                    3 => { ILL_SETUSTACK_HITS.fetch_add(1, core::sync::atomic::Ordering::Relaxed); Action::Return(0) }
                    _ => Action::Return(0),
                }
            }
            crate::guest::Op::LwpPrivate => {
                // lwp_private(cmd, which, base) — THREE args (illumos syslwp_private):
                //   cmd   = a0: _LWP_SETPRIVATE(0) | _LWP_GETPRIVATE(1)
                //   which = a1: _LWP_FSBASE(0) | _LWP_GSBASE(1)
                //   base  = a2: the new %fs/%gs base (SET), or a pointer to receive it (GET)
                // (The old code used a1 as the base — but that is `which`, always 0, so %fs
                // was being set to NULL and libc's ___errno faulted at %fs:0x110.)
                let cmd = regs.a[0];
                let which = regs.a[1];
                let base = regs.a[2];
                if trace_on!("UX_LWP") { #[cfg(feature="std")] eprintln!("[lwpp] cmd={} which={} base={:#x}", cmd, which, base); }
                if cmd == 0 {
                    // SET (%fs only; %gs unused by our single-threaded guest).
                    if which == 0 && base != 0 {
                        Action::Syscall(158, [0x1002, base, 0, 0, 0, 0]) // arch_prctl SET_FS
                    } else {
                        Action::Return(0)
                    }
                } else {
                    // GET: report the current %fs base (we cannot read it back cheaply).
                    Action::Return(0)
                }
            }
            crate::guest::Op::Mmapobj => {
                // mmapobj(fd, flags, results, &nresults, arg) -> backend does the mapping.
                let gfd = regs.a[0];
                match self.host_fd(gfd) {
                    Some(hfd) => Action::Mmapobj(hfd, regs.a[2], regs.a[3]),
                    None => Action::Return((-9i64) as u64),
                }
            }
            crate::guest::Op::Resolvepath => {
                // resolvepath(path, buf, bufsiz): copy path (as-is) into buf, return length.
                let path_ptr = regs.a[0]; let buf = regs.a[1]; let cap = regs.a[2] as usize;
                let path = Self::read_path(trap, path_ptr);
                let n = path.len().min(cap.saturating_sub(1));
                if buf != 0 && n > 0 { trap.write_mem(buf, &path[..n]); trap.write_mem(buf + n as u64, &[0]); }
                Action::Return(n as u64)
            }
            crate::guest::Op::Getcwd => {
                let buf = regs.a[0];
                if buf != 0 { trap.write_mem(buf, b"/\0"); }
                Action::Return(buf)
            }
            crate::guest::Op::SetFsTcb => {
                // OpenBSD __set_tcb(tcb): install %fs via arch_prctl(ARCH_SET_FS=0x1002).
                let tcb = regs.a[0];
                Action::Syscall(158, [0x1002, tcb, 0, 0, 0, 0])
            }
            crate::guest::Op::Getlogin => {
                // OpenBSD nr 0x31 is used BOTH as getlogin and (via a libc mmap stub) to
                // allocate the TLS block: the mmap form passes fd=-1 (r8) and
                // flags=MAP_ANON|PRIVATE (0x1002) in arg4. Detect that and issue an
                // anonymous mmap; otherwise it's a real getlogin.
                let r8 = regs.a[4];
                if r8 == u64::MAX || r8 == (-1i64) as u64 || (r8 as u32) == 0xffff_ffff {
                    // mmap(addr=0, len, prot, flags=0x1002 -> anon|priv, fd=-1, 0)
                    Action::Syscall(9, [regs.a[0], regs.a[1], regs.a[2], 0x22, u64::MAX, 0])
                } else {
                    let buf = regs.a[0]; let cap = regs.a[1] as usize;
                    if buf != 0 && cap > 0 { let n = cap.min(5); trap.write_mem(buf, &b"root\0"[..n]); }
                    Action::Return(0)
                }
            }
            crate::guest::Op::Getppid => Action::Syscall(110, [0; 6]),
            crate::guest::Op::Getuid => Action::Syscall(102, [0; 6]),
            crate::guest::Op::Setuid => Action::Return(0),
            crate::guest::Op::Geteuid => Action::Syscall(107, [0; 6]),
            crate::guest::Op::Getgid => Action::Syscall(104, [0; 6]),
            crate::guest::Op::Getegid => Action::Syscall(108, [0; 6]),
            // Signal setup: best-effort. Go's FreeBSD runtime installs handlers and a
            // sigaltstack during schedinit; we forward to the Linux syscalls with a
            // conservative struct handling so it can proceed (deep signal semantics are
            // a later refinement).
            crate::guest::Op::Sigaltstack => Action::Syscall(131, regs.a),  // Linux sigaltstack=131
            crate::guest::Op::Sigprocmask => Action::Syscall(14, regs.a),   // Linux rt_sigprocmask=14
            crate::guest::Op::Sigaction => Action::Return(0),              // accept, don't install
            // Time / entropy / addr-space: FreeBSD numbers differ from Linux; re-issue
            // as the Linux syscall (struct timespec/timespec are identical on amd64).
            crate::guest::Op::ClockGettime => {
                // Translate the guest's clockid to Linux's. FreeBSD/NetBSD are the
                // same numbering as Linux (REALTIME=0, MONOTONIC=1..), but OpenBSD
                // uses MONOTONIC=3 (vs Linux 1) and its UPTIME/others differ. Map the
                // common ones so the Go runtime's nanotime() gets a real monotonic
                // value instead of a wrong clock (or 0).
                let gid = regs.a[0];
                let gname = self.guest.name();
                let lid = if gname.eq_ignore_ascii_case("openbsd") {
                    match gid { 3 => 1u64, 4 => 2, 5 => 5, 6 => 6, _ => gid } // MONOTONIC->1, UPTIME->2, ...
                } else if gname.eq_ignore_ascii_case("solaris") || gname.eq_ignore_ascii_case("illumos") {
                    // illumos: REALTIME=3, MONOTONIC=4, ... (SVR4). Map to Linux.
                    match gid { 3 => 0u64, 4 => 1, 5 => 2, _ => gid }
                } else {
                    gid
                };
                let mut a = regs.a; a[0] = lid;
                Action::Syscall(228, a)
            }
            crate::guest::Op::Getrandom => Action::Syscall(318, regs.a),    // Linux getrandom
            crate::guest::Op::Brk => {
                if self.guest.name().eq_ignore_ascii_case("illumos") {
                    // illumos brk returns 0 on success; Linux returns the new break.
                    // Emit a Linux brk, then convert the return at syscall-exit.
                    Action::BrkIllumos(regs.a[0])
                } else {
                    Action::Syscall(12, regs.a)         // Linux brk
                }
            }
            crate::guest::Op::Munmap => Action::Syscall(11, regs.a),        // Linux munmap
            // Foreign exit: re-issue as Linux exit_group so the kernel tears down all
            // threads after finishing (no abrupt SIGKILL race). Native Linux never
            // reaches here (it Passes).
            // Exit: terminate the guest and return its code. For foreign guests the
            // backend SIGKILLs the tracee (no Linux exit_group nr to rely on).
            crate::guest::Op::Fork => Action::Fork,
            crate::guest::Op::Execve => {
                // Translate mode with a rootfs (base-linux --translate, no fd-passthrough):
                // execve() must resolve the path INSIDE the rootfs, and for a Linux guest
                // the PT_INTERP must be the rootfs's own ld.so. Rewrite arg0 to a scratch
                // copy of the rerooted (and patched) path, then let the guest kernel exec
                // it. easyos (no rootfs string) keeps Action::Execve for its supervisor.
                #[cfg(feature="std")]
                if let Some(ref rf) = self.rootfs {
                    let path0 = Self::read_path(trap, regs.a[0]);
                    if path0.first() == Some(&b'/') {
                        let real = self.reroot(&path0);
                        let ps = String::from_utf8_lossy(&real).to_string();
                        let exe = if self.guest.name().eq_ignore_ascii_case("linux") {
                            patched_rootfs_exe(&ps, rf).unwrap_or(ps)
                        } else { ps };
                        let mut z = exe.into_bytes(); z.push(0);
                        let scratch = regs.sp.wrapping_sub(0x800) & !0xf;
                        if trap.write_mem(scratch, &z) == z.len() {
                            regs.a[0] = scratch;
                            return Action::Rewrite(regs.a);
                        }
                    }
                }
                Action::Execve
            }
            crate::guest::Op::Exit | crate::guest::Op::ExitGroup => Action::Exit(regs.a[0] as i32),
            // --- fd-consuming path syscalls: perform with the mapped host fd ---
            crate::guest::Op::Getdents64 => {
                let gfd = regs.a[0];
                let buf_ptr = regs.a[1];
                let len = regs.a[2] as usize;
                match self.host_fd(gfd) {
                    Some(hfd) => {
                        let want = len.min(1 << 20);
                        let mut buf = vec![0u8; want];
                        match self.fs.getdents(hfd, &mut buf) {
                            Ok(n) => { trap.write_mem(buf_ptr, &buf[..n]); Action::Return(n as u64) }
                            Err(e) => Action::Return(e as u64),
                        }
                    }
                    None => Action::Return((-9i64) as u64), // -EBADF
                }
            }
            crate::guest::Op::Fstat => {
                let gfd = regs.a[0];
                let stat_ptr = regs.a[1];
                match self.host_fd(gfd) {
                    Some(hfd) => {
                        let mut st = [0u8; 144];
                        match self.fs.fstat(hfd, &mut st) {
                            Ok(()) => {
                                let out = self.stat_bytes(&st);
                                trap.write_mem(stat_ptr, &out);
                                Action::Return(0)
                            }
                            Err(e) => Action::Return(e as u64),
                        }
                    }
                    None => Action::Return((-9i64) as u64),
                }
            }
            crate::guest::Op::Getrlimit => {
                // getrlimit(which, struct rlimit*): return generous limits so libthr/
                // libc init is happy (stack 64MiB, everything else unlimited-ish).
                // FreeBSD struct rlimit { rlim_t cur; rlim_t max; } matches Linux.
                let which = regs.a[0] as i32;
                let ptr = regs.a[1];
                // RLIMIT_STACK(3): illumos -> 8 MiB (must match the ucontext's uc_stack
                // window advertised in getsetcontext, so libc's ul_stk = stktop - rlim
                // lands in the real mapped stack, not unmapped memory below it). Others
                // (FreeBSD etc.) -> 64 MiB as before.
                let v: u64 = if which == 3 {
                    if self.guest.name().eq_ignore_ascii_case("illumos") { 8 * 1024 * 1024 }
                    else { 64 * 1024 * 1024 }
                } else { 0x7fff_ffff_ffff_ffff };
                let mut b = [0u8; 16];
                b[0..8].copy_from_slice(&v.to_ne_bytes());
                b[8..16].copy_from_slice(&v.to_ne_bytes());
                trap.write_mem(ptr, &b);
                Action::Return(0)
            }
            crate::guest::Op::Setrlimit => Action::Return(0),
            crate::guest::Op::Chdir => {
                // chdir(path): reroot into guest scratch and issue Linux chdir(80).
                let path = Self::read_path(trap, regs.a[0]);
                let m = self.reroot(&path);
                let scratch = regs.sp.wrapping_sub(0x800) & !0xf;
                let mut z = m.clone(); z.push(0);
                if trap.write_mem(scratch, &z) == z.len() {
                    Action::Syscall(80, [scratch, 0, 0, 0, 0, 0])
                } else {
                    Action::Return((-12i64) as u64)
                }
            }
            crate::guest::Op::Unlink => {
                ILL_UNLINK_HITS.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
                // unlink(path): reroot into guest scratch and issue Linux unlink(87).
                let path = Self::read_path(trap, regs.a[0]);
                let m = self.reroot(&path);
                let scratch = regs.sp.wrapping_sub(0x800) & !0xf;
                let mut z = m.clone(); z.push(0);
                if trap.write_mem(scratch, &z) == z.len() {
                    Action::Syscall(87, [scratch, 0, 0, 0, 0, 0]) // Linux unlink
                } else {
                    Action::Return((-12i64) as u64) // -ENOMEM
                }
            }
            crate::guest::Op::Access => {
                // access(path, mode): succeed if the path exists in the fs (mode X_OK/R_OK
                // are honoured by treating a present file as accessible).
                let path = self.reroot(&Self::read_path(trap, regs.a[0]));
                let mut st = [0u8; 144];
                match self.fs.stat(&path, &mut st) {
                    Ok(()) => Action::Return(0),
                    Err(e) => Action::Return(e as u64),
                }
            }
            crate::guest::Op::Stat => {
                // stat(path, buf) / lstat(path, buf): reroot the path, stat it.
                let path_ptr = regs.a[0];
                let stat_ptr = regs.a[1];
                let path = self.reroot(&Self::read_path(trap, path_ptr));
                if trace_on!("UX_STAT") { #[cfg(feature="std")] eprintln!("[stat] {}", String::from_utf8_lossy(&path)); }
                let mut st = [0u8; 144];
                match self.fs.stat(&path, &mut st) {
                    Ok(()) => { let out = self.stat_bytes(&st); trap.write_mem(stat_ptr, &out); Action::Return(0) }
                    Err(e) => Action::Return(e as u64),
                }
            }
            crate::guest::Op::Newfstatat => {
                if trace_on!("UX_OPEN") { #[cfg(feature="std")] {
                    let pv = Self::read_path(trap, regs.a[1]);
                    eprintln!("[newfstatat] dirfd={} flags={:#x} path={}", regs.a[0] as u32 as i32, regs.a[3], String::from_utf8_lossy(&pv));
                } }
                // newfstatat(dirfd, path, statbuf, flags): resolve dirfd through the
                // map, then perform it ourselves so struct stat matches.
                // NB: dirfd is an `int`; the guest puts it in rdi zero-extended, so
                // AT_FDCWD (-100) arrives as 0xFFFFFF9C. Sign-extend the low 32 bits.
                let gdirfd = regs.a[0] as u32 as i32;
                let path_ptr = regs.a[1];
                let stat_ptr = regs.a[2];
                let flags = regs.a[3] as i32;
                let path = self.reroot(&Self::read_path(trap, path_ptr));
                let hdirfd: i32 = if gdirfd == AT_FDCWD as i32 {
                    AT_FDCWD as i32
                } else {
                    match self.fds.get(&(gdirfd as u32 as u64)).copied() {
                        Some(h) => h,
                        None => return Action::Return((-9i64) as u64), // -EBADF
                    }
                };
                let mut st = [0u8; 144];
                // AT_EMPTY_PATH (0x1000) with an empty path: stat the dirfd itself (glibc's
                // ld.so does fstatat(fd, "", &st, AT_EMPTY_PATH) to size the opened lib).
                const AT_EMPTY_PATH: i32 = 0x1000;
                if flags & AT_EMPTY_PATH != 0 && path.is_empty() && gdirfd != AT_FDCWD as i32 {
                    match self.fs.fstat(hdirfd, &mut st) {
                        Ok(()) => { let out = self.stat_bytes(&st); trap.write_mem(stat_ptr, &out); Action::Return(0) }
                        Err(e) => Action::Return(e as u64),
                    }
                } else {
                    let _ = hdirfd;
                    match self.fs.stat(&path, &mut st) {
                        Ok(()) => { let out = self.stat_bytes(&st); trap.write_mem(stat_ptr, &out); Action::Return(0) }
                        Err(e) => Action::Return(e as u64),
                    }
                }
            }
            // fcntl: file locks / flags. Executed by the supervisor on the host fd.
            // F_GETLK/F_SETLK/F_SETLKW carry a `struct flock*` in guest memory, which
            // we copy in/out (guest and supervisor are distinct processes).
            // no_std (easyos backend, no host fds): Go's runtime.checkfds polls
            // fcntl(0/1/2, F_GETFL); answer success so the runtime proceeds. Other
            // commands are treated as benign success (locks are advisory).
            #[cfg(not(feature="std"))]
            crate::guest::Op::Fcntl => {
                // no_std (easyos): no host fds; report success so Go's checkfds and
                // advisory locks proceed. fd 0/1/2 are served by the Console.
                Action::Return(0)
            }
            #[cfg(feature="std")]
            crate::guest::Op::Fcntl => {
                let gfd = regs.a[0];
                let cmd = regs.a[1] as i32;
                let arg = regs.a[2];
                match self.host_fd(gfd) {
                    Some(hfd) => {
                        const F_GETLK: i32 = 5;
                        const F_SETLK: i32 = 6;
                        const F_SETLKW: i32 = 7;
                        if cmd == F_GETLK || cmd == F_SETLK || cmd == F_SETLKW {
                            // struct flock is 32 bytes on x86_64.
                            let mut fl = [0u8; 32];
                            if cmd != F_GETLK || trap.read_mem(arg, &mut fl) > 0 {
                                trap.read_mem(arg, &mut fl);
                            }
                            // SAFETY: raw fcntl(2) with a local struct flock.
                            let r = unsafe {
                                libc::fcntl(hfd, cmd, fl.as_mut_ptr() as *mut libc::c_void)
                            };
                            if r < 0 {
                                Action::Return((-(errno() as i64)) as u64)
                            } else {
                                if cmd == F_GETLK {
                                    trap.write_mem(arg, &fl);
                                }
                                Action::Return(0)
                            }
                        } else {
                            // SAFETY: raw fcntl(2) with a scalar argument.
                            let r = unsafe { libc::fcntl(hfd, cmd, arg) };
                            if trace_on!("LU_TRACE") { #[cfg(feature="std")] eprintln!("[ux] fcntl gfd={} hfd={} cmd={} -> r={}", gfd,hfd,cmd,r); }
                            if r < 0 {
                                Action::Return((-(errno() as i64)) as u64)
                            } else {
                                Action::Return(r as u64)
                            }
                        }
                    }
                    None => Action::Return((-9i64) as u64), // -EBADF
                }
            }
            // pread64/pwrite64: positioned I/O on the host fd; buffer is in guest
            // memory, so copy it across (guest and supervisor are distinct processes).
            crate::guest::Op::Pread64 | crate::guest::Op::Pwrite64 => {
                let gfd = regs.a[0];
                let buf_ptr = regs.a[1];
                let count = regs.a[2] as usize;
                let off = regs.a[3] as i64;
                match self.host_fd(gfd) {
                    Some(hfd) => {
                        let want = count.min(1 << 20);
                        let mut b = vec![0u8; want];
                        if op == crate::guest::Op::Pwrite64 {
                            trap.read_mem(buf_ptr, &mut b);
                            match self.fs.pwrite(hfd, &b, off as u64) {
                                Ok(n) => Action::Return(n as u64), Err(e) => Action::Return(e as u64) }
                        } else {
                            match self.fs.pread(hfd, &mut b, off as u64) {
                                Ok(n) => { trap.write_mem(buf_ptr, &b[..n]); Action::Return(n as u64) }
                                Err(e) => Action::Return(e as u64) }
                        }
                    }
                    None => Action::Return((-9i64) as u64),
                }
            }
            // mmap: anonymous -> passthrough; file-backed -> rewrite the fd arg to
            // the host fd and let the GUEST's own kernel perform the mapping (the
            // supervisor cannot map into the guest's address space — it is a
            // different process in base-linux).
            crate::guest::Op::Mmap => {
                let flags = regs.a[3];
                if trace_on!("UX_MM") { #[cfg(feature="std")] eprintln!("[mm] addr={:#x} len={:#x} prot={:#x} fl={:#x} fd={}", regs.a[0],regs.a[1],regs.a[2],regs.a[3],regs.a[4] as i64); }
                // FreeBSD MAP_ANON=0x1000, Linux MAP_ANONYMOUS=0x20; fd=-1 (any width)
                // also means anonymous on both. For a foreign guest the syscall number
                // (e.g. FreeBSD 477) is not mmap on Linux, so we must re-issue it as
                // Linux mmap(9) with converted flags — Action::Pass would run the
                // foreign number on Linux and fail.
                let fd = regs.a[4];
                let anon = (flags & MAP_ANONYMOUS != 0)
                    || (flags & 0x1000 != 0) // FreeBSD/NetBSD/DragonFly/MacOS MAP_ANON
                    || (flags & 0x100 != 0)  // illumos/solaris MAP_ANON=0x100
                    || fd == u64::MAX
                    || fd == (-1i64) as u64
                    || (fd as u32) == 0xffff_ffff;
                let foreign = !self.guest.name().eq_ignore_ascii_case("linux");
                if anon {
                    if foreign {
                        // Re-issue as Linux mmap(MAP_ANONYMOUS|MAP_PRIVATE, fd=-1).
                        let nm = self.guest.name();
                        let illumos = nm.eq_ignore_ascii_case("illumos")
                            || nm.eq_ignore_ascii_case("solaris");
                        let lflags = if illumos {
                            // illumos/solaris: PRIVATE=2 FIXED=0x10 SHARED=1 ANON=0x100
                            // NORESERVE=0x40. Linux: ANON=0x20 NORESERVE=0x4000.
                            let mut f = 0u64;
                            if flags & 0x1 != 0 { f |= 0x1; }
                            if flags & 0x2 != 0 { f |= 0x2; }
                            if flags & 0x10 != 0 { f |= 0x10; }
                            if flags & 0x40 != 0 { f |= 0x4000; }
                            f | MAP_ANONYMOUS
                        } else {
                            // FreeBSD/NetBSD/DragonFly/openbsd: ANON=0x1000 -> Linux 0x20.
                            // Also drop FreeBSD-only bits that Linux misreads:
                            // MAP_GUARD(0x2000)->Linux MAP_LOCKED (EINVAL), NOCORE(0x40000),
                            // NOSYNC(0x80000), STACK(0x400) is fine.
                            {
                                let mut f = (flags & !0x1000u64 & !0x2000u64 & !0x40000u64 & !0x80000u64) | MAP_ANONYMOUS;
                                // An anonymous/guard reservation always needs PRIVATE or
                                // SHARED on Linux (MAP_ANONYMOUS alone -> EINVAL).
                                if f & (0x1 | 0x2) == 0 { f |= 0x2; }
                                f
                            }
                        };
                        // illumos MAP_ALIGN(0x200): addr is an alignment request. If set
                        // (and not MAP_FIXED), the result must be aligned to regs.a[0];
                        // the backend over-maps + trims to guarantee it.
                        if illumos && (flags & 0x200 != 0) && (flags & 0x10 == 0) {
                            Action::MmapAlign(regs.a[1], regs.a[2], lflags, regs.a[0].max(0x1000))
                        } else {
                            let addr = if illumos && (flags & 0x10 == 0) { 0 } else { regs.a[0] };
                            Action::Syscall(9, [addr, regs.a[1], regs.a[2], lflags, u64::MAX, regs.a[5]])
                        }
                    } else if !self.fd_passthrough {
                        // Translator-owned address space (easyos / pure --translate):
                        // there is no host kernel to run the guest's mmap, so emit the
                        // Linux mmap(9) for the backend to satisfy with its own frames.
                        Action::Syscall(9, [regs.a[0], regs.a[1], regs.a[2], flags | MAP_ANONYMOUS, u64::MAX, regs.a[5]])
                    } else {
                        Action::Pass
                    }
                } else {
                    let gfd = regs.a[4];
                    match self.host_fd(gfd) {
                        Some(hfd) => {
                            // In translate mode (no fd-passthrough) the guest does NOT
                            // have a kernel fd for the file — the supervisor owns the host
                            // fd — so a real file-backed mmap in the guest would fail
                            // (-EBADF). Map anonymous PRIVATE in the guest, then have the
                            // backend fill it from our fd at syscall-exit. This applies to
                            // Linux guests too when the translator owns the fd table (the
                            // easyos backend has no host kernel at all).
                            let needs_fill = foreign || !self.fd_passthrough;
                            if needs_fill {
                                let lf = if foreign {
                                    // Guest's own flags need converting to Linux mmap flags.
                                    0x20u64 /*MAP_ANONYMOUS*/ | 0x2u64 /*MAP_PRIVATE*/ | (flags & 0x10)
                                } else {
                                    // Linux guest: keep its flags (incl MAP_FIXED 0x10),
                                    // add MAP_ANONYMOUS; the fd is dropped (we fill).
                                    flags | 0x20u64
                                };
                                let a = [regs.a[0], regs.a[1], regs.a[2], lf, u64::MAX, 0u64];
                                Action::SyscallFill(9, a, hfd, regs.a[5], regs.a[1])
                            } else {
                                let mut a = regs.a;
                                a[4] = hfd as u64;
                                Action::Rewrite(a)
                            }
                        }
                        None => Action::Return((-9i64) as u64), // -EBADF
                    }
                }
            }
            // dup(fd) -> dup the host fd, give the guest a new guest fd.
            crate::guest::Op::Dup => {
                let gfd = regs.a[0];
                match self.host_fd(gfd) {
                    Some(hfd) => {
                        match self.fs.dup(hfd) {
                            Ok(nh) => Action::Return(self.map_in(nh)),
                            Err(e) => Action::Return(e as u64),
                        }
                    }
                    None => Action::Return((-9i64) as u64),
                }
            }
            // dup2(oldfd, newfd) / dup3(old,new,flags): make newfd point at oldfd.
            // newfd may be any guest number; we honour it as the guest fd number.
            #[cfg(feature="std")]
            crate::guest::Op::Dup2 | crate::guest::Op::Dup3 => {
                let gold = regs.a[0];
                let gnew = regs.a[1];
                let flags = if op == crate::guest::Op::Dup3 { regs.a[2] as i32 } else { 0 };
                match self.host_fd(gold) {
                    Some(hold) => {
                        // If gnew currently maps a host fd, close it first (dup2 semantics).
                        if let Some(h) = self.fds.remove(&gnew) { unsafe { libc::close(h); } }
                        let gnew_c = gnew as i32;
                        // SAFETY: raw dup3(2) -> we materialise a fresh host fd for the
                        // new guest fd (can't assume host fd numbers line up).
                        let r = if op == crate::guest::Op::Dup3 {
                            unsafe { libc::syscall(libc::SYS_dup3, hold, gnew_c, flags) }
                        } else {
                            // aarch64 has no dup2; emulate it with dup3(flags=0).
                            #[cfg(any(target_arch = "aarch64", target_arch = "riscv64"))]
                            let rr = unsafe { libc::syscall(libc::SYS_dup3, hold, gnew_c, 0) };
                            #[cfg(target_arch = "x86_64")]
                            let rr = unsafe { libc::syscall(libc::SYS_dup2, hold, gnew_c) };
                            rr
                        };
                        if r < 0 { Action::Return((-(errno() as i64)) as u64) }
                        else { self.fds.insert(gnew, r as i32); Action::Return(gnew) }
                    }
                    None => Action::Return((-9i64) as u64),
                }
            }
            // ioctl(fd, req, arg): re-issue with the host fd (terminal size etc.).
            #[cfg(feature="std")]
            crate::guest::Op::Ioctl => {
                let gfd = regs.a[0];
                if trace_on!("UX_IOCTL") { #[cfg(feature="std")] eprintln!("[ioctl] fd={} req={:#x} arg={:#x}", gfd, regs.a[1], regs.a[2]); }
                match self.host_fd(gfd) {
                    Some(hfd) => {
                        // SAFETY: raw ioctl(2) with a swapped fd; arg pointer unchanged
                        // (guest and supervisor share the same address space image for
                        // the structures the guest passes, which live in guest memory
                        // the supervisor can read/write via ptrace — but ioctl arg is a
                        // guest VA the host can't deref, so only scalar-safe reqs work).
                        let r = unsafe { libc::syscall(libc::SYS_ioctl, hfd, regs.a[1], regs.a[2]) };
                        if r < 0 { Action::Return((-(errno() as i64)) as u64) } else { Action::Return(r as u64) }
                    }
                    None => Action::Return((-9i64) as u64),
                }
            }
            // sendfile(out_fd, in_fd, offset*, count): both fds mapped to host fds.
            // The offset pointer lives in guest memory: copy in the value, perform,
            // write the advanced offset back.
            #[cfg(feature="std")]
            crate::guest::Op::Sendfile => {
                let gout = regs.a[0];
                let gin = regs.a[1];
                let off_ptr = regs.a[2];
                let count = regs.a[3];
                match (self.host_fd(gout), self.host_fd(gin)) {
                    (Some(hout), Some(hin)) => {
                        let mut off = [0u8; 8];
                        let has_off = off_ptr != 0;
                        if has_off { trap.read_mem(off_ptr, &mut off); }
                        let mut offv = i64::from_ne_bytes(off);
                        // SAFETY: raw sendfile(2) on host fds; offset is a local.
                        let r = unsafe {
                            libc::syscall(libc::SYS_sendfile, hout, hin,
                                if has_off { &mut offv as *mut i64 as u64 } else { 0 }, count)
                        };
                        if r < 0 { Action::Return((-(errno() as i64)) as u64) }
                        else { if has_off { trap.write_mem(off_ptr, &offv.to_ne_bytes()); } Action::Return(r as u64) }
                    }
                    _ => Action::Return((-9i64) as u64),
                }
            }
            // poll / ppoll: walk the guest's struct pollfd array, rewrite each fd to
            // its host fd, perform, then restore the guest fd numbers in the result.
            #[cfg(feature="std")]
            crate::guest::Op::Poll | crate::guest::Op::Ppoll => {
                let fds_ptr = regs.a[0];
                let nfds = regs.a[1] as usize;
                if nfds == 0 {
                    return Action::Pass;
                }
                let n = nfds.min(1024);
                // struct pollfd = { int fd; short events; short revents; } = 8 bytes.
                let mut arr = vec![0u8; n * 8];
                trap.read_mem(fds_ptr, &mut arr);
                let mut host_arr = vec![0u8; n * 8];
                let mut guest_fd = [0i32; 1024];
                let mut ok = true;
                for i in 0..n {
                    let gfd = i32::from_ne_bytes([arr[i*8], arr[i*8+1], arr[i*8+2], arr[i*8+3]]);
                    guest_fd[i] = gfd;
                    let hfd = if gfd < 0 { -1 } else { match self.host_fd(gfd as u64) { Some(h) => h, None => { ok = false; break; } } };
                    host_arr[i*8..i*8+4].copy_from_slice(&hfd.to_ne_bytes());
                    host_arr[i*8+4..i*8+8].copy_from_slice(&arr[i*8+4..i*8+8]);
                }
                if !ok { return Action::Return((-9i64) as u64); }
                // SAFETY: raw poll(2) over our rewritten array. ppoll has extra
                // (sigmask, sigsetsize) args we pass as 0 (no mask change).
                let r = unsafe {
                    if op == crate::guest::Op::Ppoll {
                        libc::syscall(libc::SYS_ppoll, host_arr.as_mut_ptr(), n, regs.a[2], 0, 0)
                    } else {
                        // aarch64/riscv64 have no legacy poll; use ppoll(timeout in
                        // timespec). Convert the ms timeout to a timespec.
                        #[cfg(target_arch = "x86_64")]
                        let rr = libc::syscall(libc::SYS_poll, host_arr.as_mut_ptr(), n, regs.a[2] as i32);
                        #[cfg(any(target_arch = "aarch64", target_arch = "riscv64"))]
                        let rr = {
                            let ms = regs.a[2] as i64;
                            let mut ts = libc::timespec {
                                tv_sec: if ms < 0 { 0 } else { ms / 1000 },
                                tv_nsec: if ms < 0 { 0 } else { (ms % 1000) * 1_000_000 },
                            };
                            let tsp: *mut libc::timespec = if ms < 0 { core::ptr::null_mut() } else { &mut ts };
                            libc::syscall(libc::SYS_ppoll, host_arr.as_mut_ptr(), n, tsp, 0, 0)
                        };
                        rr
                    }
                };
                if r < 0 { return Action::Return((-(errno() as i64)) as u64); }
                // Restore guest fd numbers + write back revents.
                for i in 0..n {
                    host_arr[i*8..i*8+4].copy_from_slice(&guest_fd[i].to_ne_bytes());
                }
                trap.write_mem(fds_ptr, &host_arr);
                Action::Return(r as u64)
            }
            // ftruncate(fd, len) / fdatasync(fd) / fsync(fd) / flock(fd,op) /
            // fchmod / fchown / fchdir: scalar fd-first syscalls done on the host fd.
            #[cfg(feature="std")]
            crate::guest::Op::Ftruncate | crate::guest::Op::Fdatasync | crate::guest::Op::Fsync
            | crate::guest::Op::Flock | crate::guest::Op::Fchmod | crate::guest::Op::Fchown
            | crate::guest::Op::Fchdir => {
                let gfd = regs.a[0];
                match self.host_fd(gfd) {
                    Some(hfd) => {
                        // Re-issue the same syscall number with the host fd in place of
                        // the guest fd; other args pass through unchanged.
                        let mut a = regs.a;
                        a[0] = hfd as u64;
                        // SAFETY: raw syscall passthrough with a swapped fd arg.
                        let r = unsafe {
                            libc::syscall(regs.nr as libc::c_long, a[0], a[1], a[2], a[3], a[4], a[5])
                        };
                        if r < 0 {
                            Action::Return((-(errno() as i64)) as u64)
                        } else {
                            Action::Return(r as u64)
                        }
                    }
                    None => Action::Return((-9i64) as u64),
                }
            }
            // Passthrough: unknown guest syscall, or a pass-by-design op (anon mmap,
            // address-space/clock/entropy that are the native kernel's on base-linux).
            // For a FOREIGN guest, an unknown nr must NOT run on the Linux kernel with
            // the foreign number (e.g. OpenBSD getlogin=49 would run Linux bind=49 and
            // corrupt libc state), so return -ENOSYS instead.
            _ => {
                if self.guest.name().eq_ignore_ascii_case("linux") {
                    Action::Pass
                } else {
                    if trace_on!("UX_EN") { #[cfg(feature="std")] eprintln!("[en] nr={:#x} a0={:#x} a1={:#x} a2={:#x} a3={:#x}", regs.nr, regs.a[0], regs.a[1], regs.a[2], regs.a[3]); }
                    Action::Return((-38i64) as u64) // -ENOSYS
                }
            }
        }
    }
}
