//! Linux syscall translation core (backend-agnostic).
//!
//! Each handler receives the guest's syscall args and guest-memory access via the
//! [`Trap`], and returns an [`Action`]. This is the "linux_sysent[]" analogue from
//! FreeBSD's linuxulator: a table from Linux syscall number to a translator.
//!
//! ## File descriptors
//!
//! File syscalls (`openat`/`read`/`write`/`close`/`lseek`) are **translated**, not
//! passed through: the linuxulator performs the operation itself and keeps a
//! guest-fd → host-fd map, handing the guest its own small fd numbers. This is the
//! shape a user-space linuxulator must have (Valgrind / user-mode QEMU do the same),
//! and it is exactly the seam the easyos backend reuses — only [`FileSys`] changes
//! (real host fds here; easyrt `FsSession` on easyos).

use crate::trap::{Action, Regs, Trap};
use std::collections::HashMap;

/// x86_64 Linux syscall numbers we translate (a subset of `asm/unistd_64.h`).
pub mod nr {
    pub const READ: u64 = 0;
    pub const WRITE: u64 = 1;
    pub const CLOSE: u64 = 3;
    pub const LSEEK: u64 = 8;
    pub const EXIT: u64 = 60;
    pub const EXIT_GROUP: u64 = 231;
    pub const OPEN: u64 = 2;
    pub const OPENAT: u64 = 257;
    pub const GETDENTS64: u64 = 217;
    pub const NEWFSTATAT: u64 = 262;
    pub const FSTAT: u64 = 5;
    pub const FTRUNCATE: u64 = 77;
    pub const FCHMOD: u64 = 91;
    pub const FCHOWN: u64 = 93;
    pub const FCHDIR: u64 = 81;
    pub const FSYNC: u64 = 74;
    pub const FDATASYNC: u64 = 75;
    pub const FLOCK: u64 = 73;
    pub const FCNTL: u64 = 72;
    pub const PREAD64: u64 = 17;
    pub const PWRITE64: u64 = 18;
    pub const MMAP: u64 = 9;
    pub const MUNMAP: u64 = 11;
    pub const BRK: u64 = 12;
    pub const CLOCK_GETTIME: u64 = 228;
    pub const GETRANDOM: u64 = 318;
}

/// Syscalls we deliberately let run **unchanged** on the host kernel.
///
/// In the base-linux backend the guest *is* a native process, so its address space
/// (`brk`/`mmap`/`munmap`) and clock/entropy are the same ones the kernel provides —
/// translating them would mean hand-rolling a VM and a clock for no gain. They are
/// listed explicitly so the intent is auditable, and so the easyos backend (where
/// these DO differ and must be implemented) has a precise checklist.
pub fn is_passthrough_by_design(n: u64) -> bool {
    matches!(n, nr::BRK | nr::MMAP | nr::MUNMAP | nr::CLOCK_GETTIME | nr::GETRANDOM)
}

/// AT_FDCWD — "path relative to the current working directory".
const AT_FDCWD: i64 = -100;

/// Where the guest's console (fd 1/2) output goes.
pub trait Console {
    fn write(&mut self, fd: u64, buf: &[u8]);
}

/// A plain "write to the supervisor's own stdio" console (base-linux default).
pub struct HostConsole;

impl Console for HostConsole {
    fn write(&mut self, _fd: u64, buf: &[u8]) {
        // SAFETY: RUST: writing our own buffer to our own fd 1; `write(2)` copies.
        unsafe {
            libc::write(1, buf.as_ptr() as *const libc::c_void, buf.len());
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
}

/// Real host file syscalls (base-linux). Falls back to the supervisor's own fds.
pub struct HostFs;

impl FileSys for HostFs {
    fn open(&mut self, path: &[u8], flags: i32) -> Result<i32, i64> {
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
}

fn errno() -> i32 {
    std::io::Error::last_os_error().raw_os_error().unwrap_or(-1).abs()
}

/// The translation state: guest-fd table + console + fs backend.
pub struct Linuxulator<C: Console, F: FileSys> {
    pub console: C,
    pub fs: F,
    /// guest fd number -> host fd. Guest fds are allocated from `first_guest_fd`.
    fds: HashMap<u64, i32>,
}

impl<C: Console, F: FileSys> Linuxulator<C, F> {
    pub fn new(console: C, fs: F) -> Self {
        Linuxulator { console, fs, fds: HashMap::new() }
    }

    /// Resolve a guest fd to a host fd. The standard fds 0/1/2 pass straight
    /// through (the guest shares the supervisor's stdio); everything else goes via
    /// the guest->host map populated by openat/pipe/etc.
    fn host_fd(&self, gfd: u64) -> Option<i32> {
        if gfd <= 2 { Some(gfd as i32) } else { self.fds.get(&gfd).copied() }
    }

    fn map_in(&mut self, host_fd: i32) -> u64 {
        // Allocate the lowest free guest fd >= 3, like a real kernel (POSIX fd
        // reuse). Guests rely on this: after close(3), the next open gets 3, and
        // dup2/fcntl(F_DUPFD) semantics depend on it.
        let mut g = 3u64;
        while self.fds.contains_key(&g) { g += 1; }
        self.fds.insert(g, host_fd);
        g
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
        match regs.nr {
            nr::WRITE => {
                let gfd = regs.a[0];
                let ptr = regs.a[1];
                let len = regs.a[2] as usize;
                let mut cap = vec![0u8; len.min(64 * 1024)];
                let got = trap.read_mem(ptr, &mut cap);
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
            nr::READ => {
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
            nr::OPEN => {
                // open(path, flags, mode) == openat(AT_FDCWD, path, flags, mode).
                let path_ptr = regs.a[0];
                let flags = regs.a[1] as i32;
                let path = Self::read_path(trap, path_ptr);
                match self.fs.open(&path, flags) {
                    Ok(hfd) => Action::Return(self.map_in(hfd)),
                    Err(e) => Action::Return(e as u64),
                }
            }
            nr::OPENAT => {
                let dirfd = regs.a[0] as i64;
                let path_ptr = regs.a[1];
                let flags = regs.a[2] as i32;
                let path = Self::read_path(trap, path_ptr);
                // Only absolute paths + AT_FDCWD are handled for now; relative dirfd
                // resolution is a later step.
                let _ = dirfd;
                if !path.starts_with(b"/") && dirfd != AT_FDCWD {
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
            nr::CLOSE => {
                let gfd = regs.a[0];
                match self.fds.remove(&gfd) {
                    Some(hfd) => match self.fs.close(hfd) {
                        Ok(()) => Action::Return(0),
                        Err(e) => Action::Return(e as u64),
                    },
                    None => Action::Return((-9i64) as u64), // -EBADF
                }
            }
            nr::LSEEK => {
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
            nr::EXIT | nr::EXIT_GROUP => Action::Exit(regs.a[0] as i32),
            // --- fd-consuming path syscalls: perform with the mapped host fd ---
            nr::GETDENTS64 => {
                let gfd = regs.a[0];
                let buf_ptr = regs.a[1];
                let len = regs.a[2] as usize;
                match self.host_fd(gfd) {
                    Some(hfd) => {
                        let want = len.min(1 << 20);
                        let mut buf = vec![0u8; want];
                        // SAFETY: raw getdents64(2) into our own buffer on a host fd.
                        let r = unsafe {
                            libc::syscall(libc::SYS_getdents64, hfd, buf.as_mut_ptr(), want)
                        };
                        if r < 0 {
                            Action::Return((-(errno() as i64)) as u64)
                        } else {
                            let n = r as usize;
                            trap.write_mem(buf_ptr, &buf[..n]);
                            Action::Return(n as u64)
                        }
                    }
                    None => Action::Return((-9i64) as u64), // -EBADF
                }
            }
            nr::FSTAT => {
                let gfd = regs.a[0];
                let stat_ptr = regs.a[1];
                match self.host_fd(gfd) {
                    Some(hfd) => {
                        // x86_64 struct stat is 144 bytes; guest and host are both
                        // x86_64 Linux, so the layout is byte-identical.
                        let mut st = [0u8; 144];
                        // SAFETY: raw fstat(2) fills our 144-byte buffer.
                        let r = unsafe {
                            libc::syscall(libc::SYS_fstat, hfd, st.as_mut_ptr())
                        };
                        if r < 0 {
                            Action::Return((-(errno() as i64)) as u64)
                        } else {
                            trap.write_mem(stat_ptr, &st);
                            Action::Return(0)
                        }
                    }
                    None => Action::Return((-9i64) as u64),
                }
            }
            nr::NEWFSTATAT => {
                // newfstatat(dirfd, path, statbuf, flags): resolve dirfd through the
                // map, then perform it ourselves so struct stat matches.
                // NB: dirfd is an `int`; the guest puts it in rdi zero-extended, so
                // AT_FDCWD (-100) arrives as 0xFFFFFF9C. Sign-extend the low 32 bits.
                let gdirfd = regs.a[0] as u32 as i32;
                let path_ptr = regs.a[1];
                let stat_ptr = regs.a[2];
                let flags = regs.a[3] as i32;
                let path = Self::read_path(trap, path_ptr);
                let hdirfd: i32 = if gdirfd == AT_FDCWD as i32 {
                    libc::AT_FDCWD
                } else {
                    match self.fds.get(&(gdirfd as u32 as u64)).copied() {
                        Some(h) => h,
                        None => return Action::Return((-9i64) as u64), // -EBADF
                    }
                };
                let mut c = vec![0u8; path.len() + 1];
                c[..path.len()].copy_from_slice(&path);
                let mut st = [0u8; 144];
                // SAFETY: raw newfstatat(2) with a valid NUL-terminated path + buffer.
                let r = unsafe {
                    libc::syscall(
                        libc::SYS_newfstatat,
                        hdirfd,
                        c.as_ptr() as *const libc::c_char,
                        st.as_mut_ptr(),
                        flags,
                    )
                };
                if r < 0 {
                    Action::Return((-(errno() as i64)) as u64)
                } else {
                    trap.write_mem(stat_ptr, &st);
                    Action::Return(0)
                }
            }
            // fcntl: file locks / flags. Executed by the supervisor on the host fd.
            // F_GETLK/F_SETLK/F_SETLKW carry a `struct flock*` in guest memory, which
            // we copy in/out (guest and supervisor are distinct processes).
            nr::FCNTL => {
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
            nr::PREAD64 | nr::PWRITE64 => {
                let gfd = regs.a[0];
                let buf_ptr = regs.a[1];
                let count = regs.a[2] as usize;
                let off = regs.a[3] as i64;
                match self.host_fd(gfd) {
                    Some(hfd) => {
                        let want = count.min(1 << 20);
                        let mut b = vec![0u8; want];
                        if regs.nr == nr::PWRITE64 {
                            trap.read_mem(buf_ptr, &mut b);
                            // SAFETY: raw pwrite64(2) with our buffer.
                            let r = unsafe { libc::syscall(libc::SYS_pwrite64, hfd, b.as_ptr(), want, off) };
                            if r < 0 { Action::Return((-(errno() as i64)) as u64) } else { Action::Return(r as u64) }
                        } else {
                            // SAFETY: raw pread64(2) into our buffer.
                            let r = unsafe { libc::syscall(libc::SYS_pread64, hfd, b.as_mut_ptr(), want, off) };
                            if r < 0 { Action::Return((-(errno() as i64)) as u64) }
                            else { let n = r as usize; trap.write_mem(buf_ptr, &b[..n]); Action::Return(n as u64) }
                        }
                    }
                    None => Action::Return((-9i64) as u64),
                }
            }
            // ftruncate(fd, len) / fdatasync(fd) / fsync(fd) / flock(fd,op) /
            // fchmod / fchown / fchdir: scalar fd-first syscalls done on the host fd.
            nr::FTRUNCATE | nr::FDATASYNC | nr::FSYNC | nr::FLOCK | nr::FCHMOD
            | nr::FCHOWN | nr::FCHDIR => {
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
            // Explicitly-passed-through: the guest's own address space / clock /
            // entropy are the kernel's, identical to the host. See the doc on
            // `is_passthrough_by_design`.
            n if is_passthrough_by_design(n) => Action::Pass,
            _ => Action::Pass,
        }
    }
}
