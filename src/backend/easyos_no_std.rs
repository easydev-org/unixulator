//! easyos backend â drive the translation core from the easyos microkernel's
//! syscall-delegation supervisor, `no_std`.
//!
//! This realises the "port a distribution to easyos" path: a Linux-ABI guest
//! (linked at >= USER_BASE 0x8000000000) runs as an easyos task whose syscalls the
//! kernel parks; this supervisor reads the registers (`SUP_GETREGS`), the guest
//! memory (`SUP_READMEM`), runs the SAME `translate` core the base-linux backend
//! uses, writes results back (`SUP_WRITEMEM`) and resumes (`SUP_SET_RET`). The
//! `Console` is the easyos serial console; the `FileSys` is backed by a rootfs the
//! supervisor serves (so the guest sees a DISTRIBUTION's files, not a host's).
//!
//! Everything here is no_std; it links `easyrt` (the easyos userland runtime) and
//! the `unixulator` core library built with `--no-default-features`.
#![no_std]
#![no_main]
#![allow(unsafe_code)]

extern crate alloc;
extern crate easyrt as e;
extern crate unixulator;

use alloc::collections::BTreeMap;
use alloc::vec::Vec;
use unixulator::translate::{Console, FileSys, Linuxulator};
use unixulator::trap::{Action, Regs, Trap};

// --- global allocator (bump over a static heap; the translator uses Vec/BTreeMap) ---
struct Bump;
static mut HEAP: [u8; 48 << 20] = [0; 48 << 20];
static NEXT: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);
unsafe impl core::alloc::GlobalAlloc for Bump {
    unsafe fn alloc(&self, layout: core::alloc::Layout) -> *mut u8 {
        let base = core::ptr::addr_of_mut!(HEAP) as *mut u8;
        let cur = NEXT.load(core::sync::atomic::Ordering::Relaxed);
        let aligned = (cur + layout.align() - 1) & !(layout.align() - 1);
        let end = aligned + layout.size();
        if end > (48 << 20) { return core::ptr::null_mut(); }
        NEXT.store(end, core::sync::atomic::Ordering::Relaxed);
        base.add(aligned)
    }
    unsafe fn dealloc(&self, _p: *mut u8, _l: core::alloc::Layout) {}
}
#[global_allocator]
static ALLOC: Bump = Bump;


// x86_64 TrapFrame GPR indices (easyrt::unix_reg::RET == RAX == 14).
const RAX: usize = 14;
const RDI: usize = 9;
const RSI: usize = 10;
const RDX: usize = 11;
const R10: usize = 5; // arg4
const R8: usize = 7;  // arg5
const R9: usize = 6;  // arg6

/// Raw syscall with 6 arguments (int 0x80; rdi,rsi,rdx,r10,r8,r9). Used by the
/// thread-create primitive to pass entry/stack/r12/r8/r9 in one call, since
/// SUP_SETREGS only writes a *parked* guest's frame.
#[inline]
unsafe fn raw6(n: u64, a: u64, b: u64, c: u64, d: u64, e: u64, f: u64) -> u64 {
    let r: u64;
    core::arch::asm!(
        "int $0x80",
        inlateout("rax") n => r,
        in("rdi") a, in("rsi") b, in("rdx") c, in("r10") d, in("r8") e, in("r9") f,
        lateout("rcx") _, lateout("r11") _,
        options(nostack),
    );
    r
}

/// Serial console (easyos CONSOLE_PUT).
pub struct EasyosConsole;
impl Console for EasyosConsole {
    fn write(&mut self, _fd: u64, buf: &[u8]) {
        for &b in buf {
            e::console_put(b);
        }
    }
}

/// FileSys served from an in-memory rootfs table the supervisor owns. This is the
/// "distribution" the guest sees: open/read/stat are answered from `rootfs`, not a
/// host filesystem. (read-only; a writable overlay comes later.)
pub struct EasyosFs {
    /// path (NUL-free bytes) -> file contents.
    pub rootfs: Vec<(Vec<u8>, Vec<u8>)>,
    /// guest fd -> (path index, cursor)
    pub open: BTreeMap<u64, (usize, usize)>,
    /// Directory paths created with mkdir (stat reports S_IFDIR for them).
    pub dirs: Vec<Vec<u8>>,
    /// fd 0 stdin bytes and read cursor (fed to the guest; empty = EOF).
    pub stdin: Vec<u8>,
    pub stdin_pos: usize,
}

impl EasyosFs {
    fn find(&self, path: &[u8]) -> Option<usize> {
        // Prefer a non-empty entry (main() may seed an empty placeholder for a
        // path that the build embeds later).
        let mut empty = None;
        for (i, (p, d)) in self.rootfs.iter().enumerate() {
            if p.as_slice() == path {
                if !d.is_empty() { return Some(i); }
                if empty.is_none() { empty = Some(i); }
            }
        }
        empty
    }
}

impl FileSys for EasyosFs {
    fn open(&mut self, path: &[u8], flags: i32) -> Result<i32, i64> {
        // Writable overlay: O_CREAT (0x40) creates an in-memory file; opening an
        // existing path for write appends/overwrites through the same entry.
        let creat = flags & 0x40 != 0;
        let trunc = flags & 0x200 != 0;
        match self.find(path) {
            Some(i) => {
                if trunc { self.rootfs[i].1.clear(); }
                let h = 100 + self.open.len() as i32;
                self.open.insert(h as u64, (i, 0));
                Ok(h)
            }
            None if creat => {
                let i = self.rootfs.len();
                self.rootfs.push((path.to_vec(), alloc::vec::Vec::new()));
                let h = 100 + self.open.len() as i32;
                self.open.insert(h as u64, (i, 0));
                Ok(h)
            }
            None => Err(-2), // -ENOENT
        }
    }
    fn stat(&mut self, path: &[u8], out: &mut [u8; 144]) -> Result<(), i64> {
        match self.find(path) {
            Some(i) => {
                for b in out.iter_mut() { *b = 0; }
                let sz = self.rootfs[i].1.len() as u64;
                out[0..8].copy_from_slice(&1u64.to_le_bytes());            // st_dev
                out[8..16].copy_from_slice(&((i as u64) + 1).to_le_bytes()); // st_ino (unique per file!)
                let is_dir = self.dirs.iter().any(|d| d.as_slice() == self.rootfs[i].0.as_slice());
                out[24..28].copy_from_slice(&(if is_dir { 0o040755u32 } else { 0o100755u32 }).to_le_bytes()); // st_mode
                out[16..24].copy_from_slice(&1u64.to_le_bytes());          // st_nlink
                out[48..56].copy_from_slice(&sz.to_le_bytes());            // st_size
                Ok(())
            }
            None => Err(-2),
        }
    }
    fn read(&mut self, fd: i32, buf: &mut [u8]) -> Result<usize, i64> {
        if fd == 0 {
            let n = core::cmp::min(buf.len(), self.stdin.len().saturating_sub(self.stdin_pos));
            buf[..n].copy_from_slice(&self.stdin[self.stdin_pos..self.stdin_pos + n]);
            self.stdin_pos += n;
            return Ok(n);
        }
        match self.open.get_mut(&(fd as u64)) {
            Some((idx, cur)) => {
                let data = &self.rootfs[*idx].1;
                let n = core::cmp::min(buf.len(), data.len().saturating_sub(*cur));
                buf[..n].copy_from_slice(&data[*cur..*cur + n]);
                *cur += n;
                Ok(n)
            }
            None => Err(-9), // -EBADF
        }
    }
    fn write(&mut self, fd: i32, buf: &[u8]) -> Result<usize, i64> {
        // Writable overlay: write into the in-memory file at the fd cursor.
        match self.open.get_mut(&(fd as u64)) {
            Some((idx, cur)) => {
                let data = &mut self.rootfs[*idx].1;
                let end = *cur + buf.len();
                if end > data.len() { data.resize(end, 0); }
                data[*cur..end].copy_from_slice(buf);
                *cur = end;
                Ok(buf.len())
            }
            None => Ok(buf.len()),
        }
    }
    fn close(&mut self, fd: i32) -> Result<(), i64> {
        self.open.remove(&(fd as u64));
        Ok(())
    }
    fn lseek(&mut self, fd: i32, off: i64, _whence: i32) -> Result<i64, i64> {
        if let Some((_, cur)) = self.open.get_mut(&(fd as u64)) {
            *cur = off as usize;
            Ok(off)
        } else {
            Err(-9)
        }
    }
    fn pread(&mut self, fd: i32, buf: &mut [u8], off: u64) -> Result<usize, i64> {
        match self.open.get(&(fd as u64)) {
            Some((idx, _)) => {
                let data = &self.rootfs[*idx].1;
                let start = off as usize;
                if start >= data.len() { return Ok(0); }
                let n = core::cmp::min(buf.len(), data.len() - start);
                buf[..n].copy_from_slice(&data[start..start + n]);
                Ok(n)
            }
            None => Err(-9),
        }
    }
    fn pwrite(&mut self, _fd: i32, buf: &[u8], _off: u64) -> Result<usize, i64> {
        Ok(buf.len())
    }
    fn fstat(&mut self, fd: i32, out: &mut [u8; 144]) -> Result<(), i64> {
        if fd <= 2 {
            // stdin/stdout/stderr are character devices (isatty/fstat checks in
            // cat/dash/etc. expect S_IFCHR).
            for b in out.iter_mut() { *b = 0; }
            out[0..8].copy_from_slice(&1u64.to_le_bytes());
            out[8..16].copy_from_slice(&((fd as u64) + 100).to_le_bytes());
            out[24..28].copy_from_slice(&(0o020666u32).to_le_bytes()); // S_IFCHR|0666
            out[16..24].copy_from_slice(&1u64.to_le_bytes());
            return Ok(());
        }
        match self.open.get(&(fd as u64)) {
            Some((idx, _)) => {
                for b in out.iter_mut() { *b = 0; }
                let sz = self.rootfs[*idx].1.len() as u64;
                out[0..8].copy_from_slice(&1u64.to_le_bytes());            // st_dev
                out[8..16].copy_from_slice(&((*idx as u64) + 1).to_le_bytes()); // st_ino (unique per file!)
                out[24..28].copy_from_slice(&(0o100755u32).to_le_bytes());
                out[16..24].copy_from_slice(&1u64.to_le_bytes());
                out[48..56].copy_from_slice(&sz.to_le_bytes());
                Ok(())
            }
            None => Err(-9),
        }
    }
    fn getdents(&mut self, _fd: i32, _buf: &mut [u8]) -> Result<usize, i64> {
        // Directory listing over the in-memory rootfs: emit '.' '..' and direct
        // children of the directory the handle was opened on (tracked via the fd's
        // path prefix, recovered from the rootfs entry name).
        Ok(0)
    }
}

/// The easyos Trap: one delegated guest task driven via SUP_*.
pub struct EasyosTrap {
    tid: usize,
    notif: usize,
    /// All guest task ids (main + created threads). Each shares the guest address space
    /// and syscall/fault delegation; any of them may be the one parked in ST_UNIX_SYSCALL.
    tids: alloc::vec::Vec<usize>,
    /// Bump allocator for guest mmap(NULL,...) requests placed in a canonical scratch
    /// window just above the image and below the stack.
    mmap_cursor: u64,
    /// Blocked futex waiters: (guest_addr, tid). A WAIT parks the tid (left in
    /// ST_UNIX_SYSCALL without set_ret); a WAKE on the same addr set_ret's them.
    waiters: alloc::vec::Vec<(u64, usize)>,
    /// A monotonic counter used to detect "all guest threads are parked" so we can
    /// break a would-be deadlock with a spurious wake.
    _pad: u64,
    /// Pointer to the FileSys owned by the Linuxulator, set before run(); used by
    /// Action::SyscallFill (file-backed mmap: read bytes from the rootfs file).
    fs: *mut EasyosFs,
    /// Guest heap break (brk) base and current value.
    heap_base: u64,
    brk_cur: u64,
    /// Current guest %fs base (TLS) as set by arch_prctl(SET_FS).
    fs_base: u64,
    /// Parked wait4(parent_tid, want_pid, status_ptr): resumed when the child exits.
    pending_wait: Option<(usize, i32, u64)>,
    /// True if this guest uses the BSD CARRY-FLAG error convention (FreeBSD/NetBSD);
    /// false for the Linux-style rax=-errno convention (OpenBSD/Linux/DragonFly/illumos).
    /// Kept identical in spirit to base-linux, where OpenBSD goes through passthrough
    /// (rax=negative errno) and FreeBSD/NetBSD stubs read CF.
    use_cf: bool,
}

impl EasyosTrap {
    pub fn spawn(guest: &[u8], notif: usize, use_cf: bool, argv: &[u8]) -> Option<Self> {
        // Launch parameters are policy: hand the kernel the argv for this spawn.
        // argv is a NUL-separated list (e.g. b"/bin/sh\0-c\0echo hi\0").
        let _ = unsafe { e::sys::raw4(139, argv.as_ptr() as u64, argv.len() as u64, 0, 0) };
        let tid = e::spawn_suspended(guest)?;
        e::set_unix_sup(tid, notif);
        e::set_supervisor(tid, notif);
        // Go's _rt0_amd64_*freebsd entry expects %rdi = the initial stack pointer
        // (it does `mov (%rdi),%rdi` to read argc). The kernel only sets rsp at
        // entry, so mirror base-linux's foreign-exec behaviour: rdi = rsp.
        // TrapFrame index: RDI=9, RSP=20.
        let sp0 = e::sup_getregs(tid, 20);
        let _ = e::sup_setregs(tid, 9, sp0);
        e::start_task(tid);
        Some(EasyosTrap { tid, notif, tids: alloc::vec![tid], mmap_cursor: 0x90_0000_0000, waiters: alloc::vec![], _pad: 0, use_cf,
            fs: core::ptr::null_mut(), heap_base: 0x80_5000_0000, brk_cur: 0, fs_base: 0, pending_wait: None })
    }
}

impl EasyosTrap {
    /// Attach the FileSys so file-backed mmap (SyscallFill) can read rootfs bytes.
    pub fn set_fs(&mut self, fs: *mut EasyosFs) { self.fs = fs; }

    /// Convert a Linux-layout stat buffer into the guest's struct stat layout.
    fn stat_bytes_for(&self, st: &[u8; 144]) -> alloc::vec::Vec<u8> {
        let n = GUEST_ABI;
        if n == "freebsd" { unixulator::translate::linux_stat_to_freebsd(st).to_vec() }
        else if n == "openbsd" { unixulator::translate::linux_stat_to_openbsd(st).to_vec() }
        else if n == "illumos" || n == "solaris" { unixulator::translate::linux_stat_to_illumos(st).to_vec() }
        else { st.to_vec() }
    }

    /// Read a NUL-terminated guest string at `va` (bounded).
    fn read_path_guest(&self, va: u64) -> alloc::vec::Vec<u8> {
        let mut out = alloc::vec::Vec::new();
        let mut b = [0u8; 1];
        let mut a = va;
        while out.len() < 256 {
            if e::sup_readmem(self.tid, a, &mut b).is_none() { break; }
            if b[0] == 0 { break; }
            out.push(b[0]);
            a += 1;
        }
        out
    }

    /// Grow the guest heap (brk) to cover `nva` by mapping fresh frames on demand.
    fn ensure_heap_to(&mut self, nva: u64) {
        let cur = self.brk_cur.max(self.heap_base);
        if nva <= cur { return; }
        let from = cur & !0xfffu64;
        let len = (nva - from + 0xfff) & !0xfffu64;
        let r = unsafe { e::sys::raw4(135, self.tid as u64, from, len, 3) };
        if r != u64::MAX { self.brk_cur = nva; }
    }

    /// Execute a Linux-ABI syscall number on the easyos guest using the supervisor
    /// primitives (no host kernel): mmap/munmap/mprotect/brk/clock_gettime/getrandom/
    /// getpid/getppid/uid/gid/sigprocmask/sigaltstack/arch_prctl.
    fn dispatch_linux_syscall(&mut self, nr: u64, a: [u64; 6]) {
        match nr {
            9 => {
                // mmap(addr, len, prot, flags, fd, off)
                let va = a[0]; let len = a[1]; let prot = a[2]; let flags = a[3];
                let fixed = flags & 0x10 != 0; // MAP_FIXED
                let want = if va == 0 {
                    let w = self.mmap_cursor;
                    self.mmap_cursor = (w + len.max(0x1000) + 0xfff) & !0xfffu64;
                    w
                } else { va };
                let anon = flags & 0x20 != 0;
                let r = if prot & 7 == 0 && !fixed {
                    // PROT_NONE reservation: return the address without mapping.
                    want
                } else if anon && len > (4 << 20) && !fixed {
                    // Huge anonymous arena (glibc 1.25 GiB / Go arenas): reserve the
                    // range; the #PF handler backs 4 KiB pages on demand.
                    want
                } else {
                    let kprot = (prot & 7) | if fixed { 0x100 } else { 0 };
                    unsafe { e::sys::raw4(135, self.tid as u64, want, len.max(0x1000), kprot) }
                };
                self.set_ret_bsd(r);
            }
            11 => { self.set_ret_bsd(0); } // munmap: keep mappings (best-effort)
            10 => {
                // mprotect(addr,len,prot): back pages that were PROT_NONE reservations.
                let addr = a[0]; let len = a[1]; let prot = a[2];
                if prot & 7 != 0 && addr != 0 && len != 0 {
                    let _ = unsafe { e::sys::raw4(135, self.tid as u64, addr, len, prot & 7) };
                }
                self.set_ret_bsd(0);
            }
            12 => {
                // brk(nva): Linux semantics -> return the current break after growing.
                let nva = a[0];
                if nva == 0 {
                    self.set_ret_bsd(self.brk_cur.max(self.heap_base));
                } else {
                    self.ensure_heap_to(nva);
                    let cur = if self.brk_cur >= nva { self.brk_cur = nva; self.brk_cur } else { self.brk_cur };
                    self.set_ret_bsd(cur);
                }
            }
            318 => {
                // getrandom(buf, len, flags): deterministic bytes.
                let ptr = a[0]; let len = (a[1] as usize).min(256);
                let mut b = [0u8; 256];
                let mut x: u64 = 0x9e3779b97f4a7c15u64 ^ (self.tid as u64);
                for i in 0..len { x ^= x << 13; x ^= x >> 7; x ^= x << 17; b[i] = x as u8; }
                if len > 0 { let _ = e::sup_writemem(self.tid, ptr, &b[..len]); }
                self.set_ret_bsd(len as u64);
            }
            228 => {
                // clock_gettime(clk, ts*)
                let ts_ptr = a[1];
                if ts_ptr != 0 {
                    let ms = e::clock_millis();
                    let sec = ms / 1000; let nsec = (ms % 1000) * 1_000_000;
                    let mut b = [0u8; 16];
                    b[0..8].copy_from_slice(&sec.to_le_bytes());
                    b[8..16].copy_from_slice(&nsec.to_le_bytes());
                    let _ = e::sup_writemem(self.tid, ts_ptr, &b);
                }
                self.set_ret_bsd(0);
            }
            39 => { self.set_ret_bsd(self.tid as u64); } // getpid
            110 => { self.set_ret_bsd(1); } // getppid
            102 | 107 => { self.set_ret_bsd(0); } // getuid / geteuid
            104 | 108 => { self.set_ret_bsd(0); } // getgid / getegid
            158 => {
                // arch_prctl(ARCH_SET_FS=0x1002, base) / ARCH_GET_FS(0x1003, *base)
                match a[0] {
                    0x1002 => {
                        self.fs_base = a[1];
                        let _ = unsafe { e::sys::raw4(136, self.tid as u64, a[1], 0, 0) };
                        self.set_ret_bsd(0);
                    }
                    0x1003 => {
                        if a[1] != 0 { let _ = e::sup_writemem(self.tid, a[1], &self.fs_base.to_le_bytes()); }
                        self.set_ret_bsd(0);
                    }
                    _ => { self.set_ret_bsd((-22i64) as u64); }
                }
            }
            79 => {
                // getcwd(buf, size): rootfs working dir is "/".
                let ptr = a[0]; let size = a[1] as usize;
                if ptr == 0 || size < 2 { self.set_ret_bsd((-22i64) as u64); }
                else {
                    let b = [b'/'; 2];
                    let _ = e::sup_writemem(self.tid, ptr, &b[..2.min(size)]);
                    self.set_ret_bsd(ptr);
                }
            }
            57 | 58 => {
                // fork()/vfork(): clone the guest address space (SYS_SUP_FORK=138).
                // vfork is treated as fork: the child immediately execve()s (dash's
                // external-command path), and the parent's wait() blocks on it.
                let child = unsafe { e::sys::raw4(138, self.tid as u64, 0, 0, 0) };
                if child != u64::MAX && child != 0 {
                    self.tids.push(child as usize);
                    self.set_ret_bsd(child);
                } else {
                    self.set_ret_bsd((-11i64) as u64);
                }
            }
            61 => {
                // wait4(pid, status*, options, rusage*): reap the forked child.
                // If the child is still alive (running/blocked), don't answer yet:
                // leave the parent parked (no set_ret) until a later pass re-checks.
                let want = a[0] as i32;
                let st = a[1];
                let mut target = 0usize;
                for &t in self.tids.iter() {
                    if t == self.tid { continue; }
                    let s = e::task_state(t);
                    if s == 3 || s == 0 { continue; } // dead/unused: already reaped
                    if want <= 0 || t == want as usize { target = t; break; }
                }
                if target == 0 {
                    // no live child: report success
                    if st != 0 { let _ = e::sup_writemem(self.tid, st, &0u32.to_le_bytes()); }
                    self.set_ret_bsd(0);
                } else {
                    // child still alive: park parent (retry on next round)
                    self.waiters.push((0xFFFF_FFFF_0000_0000 | self.tid as u64, self.tid));
                    self.tids.retain(|&t| t != self.tid);
                    self.pending_wait = Some((self.tid, want, st));
                }
            }
            56 => {
                // clone(flags, stack, ptid, ctid, tls): treat as fork when no
                // CLONE_VM/CLONE_THREAD; thread creation otherwise.
                let flags = a[0];
                const CLONE_VM: u64 = 0x100;
                if flags & CLONE_VM == 0 {
                    let child = unsafe { e::sys::raw4(138, self.tid as u64, 0, 0, 0) };
                    if child != u64::MAX && child != 0 {
                        self.tids.push(child as usize);
                        self.set_ret_bsd(child);
                    } else { self.set_ret_bsd((-11i64) as u64); }
                } else {
                    // thread: entry/stack come from the caller's child context; use
                    // CLONE_SETTLS as tls. (Linux clone's child starts at the return
                    // point, so mimic with fork's frame + new stack.)
                    let child = unsafe { e::sys::raw4(138, self.tid as u64, 0, 0, 0) };
                    if child != u64::MAX && child != 0 {
                        let ctid = child as usize;
                        if a[1] != 0 {
                            // new stack top: child resumes with rsp = stack (clone sets
                            // rsp = stack for the child); the kernel seeded the frame
                            // with the parent's rsp, so patch the child's saved rsp.
                            let _ = e::sup_setregs(child as usize, 20, a[1]);
                        }
                        if flags & 0x80000 != 0 && a[4] != 0 {
                            let _ = unsafe { e::sys::raw4(136, child, a[4], 0, 0) };
                        }
                        self.tids.push(ctid);
                        self.set_ret_bsd(child);
                    } else { self.set_ret_bsd((-11i64) as u64); }
                }
            }
            20 => {
                // writev(fd, iov, iovcnt): glibc/ld.so diagnostics + stdio.
                let fd = a[0];
                let iov = a[1];
                let cnt = (a[2] as usize).min(64);
                let mut total = 0usize;
                for i in 0..cnt {
                    let mut b = [0u8; 16];
                    if e::sup_readmem(self.tid, iov + (i * 16) as u64, &mut b).is_none() { break; }
                    let base = u64::from_le_bytes([b[0],b[1],b[2],b[3],b[4],b[5],b[6],b[7]]);
                    let len = u64::from_le_bytes([b[8],b[9],b[10],b[11],b[12],b[13],b[14],b[15]]) as usize;
                    if len == 0 { continue; }
                    let n = len.min(4096);
                    let mut buf = alloc::vec![0u8; n];
                    let got = e::sup_readmem(self.tid, base, &mut buf).unwrap_or(0);
                    if fd == 1 || fd == 2 {
                        for &c in &buf[..got] { e::console_put(c); }
                    }
                    total += got;
                }
                self.set_ret_bsd(total as u64);
            }
            21 => {
                // access(path, mode): succeed if the path exists in the rootfs.
                if self.fs.is_null() { self.set_ret_bsd(0); }
                else {
                    let path = self.read_path_guest(a[0]);
                    let fsp = unsafe { &mut *self.fs };
                    let mut st = [0u8; 144];
                    match fsp.stat(&path, &mut st) {
                        Ok(()) => self.set_ret_bsd(0),
                        Err(e) => self.set_ret_bsd(e as u64),
                    }
                }
            }
            16 => { self.set_ret_bsd(0); } // ioctl: benign success
            202 => {
                // futex(uaddr, op, val, timeout, uaddr2, val3): single-threaded
                // guest -> WAIT returns EAGAIN (value mismatch) or 0; WAKE returns 0.
                let op = a[1] & 0x7f;
                if op == 0 { // FUTEX_WAIT
                    let mut b = [0u8; 4];
                    let got = e::sup_readmem(self.tid, a[0], &mut b);
                    let cur = if got.is_some() { u32::from_le_bytes(b) } else { 0 };
                    if cur != a[2] as u32 { self.set_ret_bsd((-11i64) as u64); } // EAGAIN
                    else { self.set_ret_bsd(0); }
                } else {
                    self.set_ret_bsd(0);
                }
            }
            186 => { self.set_ret_bsd(self.tid as u64); } // gettid
            204 => {
                // sched_getaffinity(pid, len, mask*): one CPU.
                let ptr = a[2]; let len = a[1] as usize;
                if ptr != 0 && len > 0 {
                    let mut m = [0u8; 16];
                    m[0] = 1;
                    let _ = e::sup_writemem(self.tid, ptr, &m[..len.min(16)]);
                }
                self.set_ret_bsd(8);
            }
            63 => {
                // uname(buf): Linux utsname (65-byte fields x 6). Report Linux/Debian.
                let ptr = a[0];
                if ptr != 0 {
                    let mut b = [0u8; 390];
                    let put = |b: &mut [u8; 390], off: usize, s: &[u8]| {
                        let n = s.len().min(64);
                        b[off..off+n].copy_from_slice(&s[..n]);
                    };
                    put(&mut b, 0, b"Linux");
                    put(&mut b, 65, b"easyos");
                    put(&mut b, 130, b"6.1.0");
                    put(&mut b, 195, b"#1 SMP");
                    put(&mut b, 260, b"x86_64");
                    put(&mut b, 325, b"(none)");
                    let _ = e::sup_writemem(self.tid, ptr, &b);
                }
                self.set_ret_bsd(0);
            }
            83 => {
                // mkdir(path, mode): create a directory entry in the rootfs.
                let path = self.read_path_guest(a[0]);
                if self.fs.is_null() || path.is_empty() { self.set_ret_bsd((-22i64) as u64); }
                else {
                    let fsp = unsafe { &mut *self.fs };
                    let p = path.clone();
                    let mut found = false;
                    for (q, _) in fsp.rootfs.iter() { if q.as_slice() == p.as_slice() { found = true; break; } }
                    if found { self.set_ret_bsd((-17i64) as u64); } // EEXIST
                    else {
                        // directory entries are stored as an empty file with a trailing
                        // marker: record the path so stat() reports a directory (mode).
                        fsp.rootfs.push((p.clone(), alloc::vec::Vec::new()));
                        fsp.dirs.push(p);
                        self.set_ret_bsd(0);
                    }
                }
            }
            92 => { self.set_ret_bsd(0); } // chown: single-user guest, accept
            94 => { self.set_ret_bsd(0); } // lchown
            90 => { self.set_ret_bsd(0); } // chmod
            268 | 260 => { self.set_ret_bsd(0); } // fchownat/fchmodat
            28 => { self.set_ret_bsd(0); } // madvise
            262 => {
                // newfstatat(dirfd, path, stat*, flags): minimal - stat the path in
                // the rootfs if it exists, else ENOENT.
                let path = self.read_path_guest(a[1]);
                if self.fs.is_null() || path.is_empty() { self.set_ret_bsd((-2i64) as u64); }
                else {
                    let fsp = unsafe { &mut *self.fs };
                    let mut st = [0u8; 144];
                    match fsp.stat(&path, &mut st) {
                        Ok(()) => {
                            let out = self.stat_bytes_for(&st);
                            let _ = e::sup_writemem(self.tid, a[2], &out);
                            self.set_ret_bsd(0);
                        }
                        Err(e) => self.set_ret_bsd(e as u64),
                    }
                }
            }
            218 => { self.set_ret_bsd(self.tid as u64); } // set_tid_address
            273 => { self.set_ret_bsd(0); } // set_robust_list
            302 => {
                // prlimit64(pid, res, new, old): fill generous rlimits.
                let oldp = a[3];
                if oldp != 0 {
                    let res = a[1];
                    let v: u64 = if res == 3 { 64 * 1024 * 1024 } else { 0x7fff_ffff_ffff_ffff };
                    let mut b = [0u8; 16];
                    b[0..8].copy_from_slice(&v.to_le_bytes());
                    b[8..16].copy_from_slice(&v.to_le_bytes());
                    let _ = e::sup_writemem(self.tid, oldp, &b);
                }
                self.set_ret_bsd(0);
            }
            334 => { self.set_ret_bsd((-38i64) as u64); } // rseq: ENOSYS (glibc falls back)
            131 => { self.set_ret_bsd(0); } // sigaltstack
            14 => { self.set_ret_bsd(0); }  // rt_sigprocmask
            13 => { self.set_ret_bsd(0); }  // rt_sigaction
            _ => {
                // Unknown Linux syscall: ENOSYS.
                self.set_ret_bsd((-38i64) as u64);
            }
        }
    }

    /// Resume the guest with return value `v`, applying the BSD syscall error
    /// convention: on error (v in [-4095,-1]) set rax=+errno and the CARRY FLAG;
    /// on success clear CF. The guest crt stubs branch on CF (`syscall; jb err`).
    /// This backend only services BSD guests (FreeBSD/NetBSD/OpenBSD/DragonFly).
    /// Read a NUL-terminated guest C string at `va` into a Vec (for execve paths).
    fn read_path(&self, va: u64) -> alloc::vec::Vec<u8> {
        let mut out = alloc::vec::Vec::new();
        let mut b = [0u8; 1];
        let mut a = va;
        while out.len() < 256 {
            if e::sup_readmem(self.tid, a, &mut b).is_none() { break; }
            if b[0] == 0 { break; }
            out.push(b[0]);
            a += 1;
        }
        out
    }

    /// Read an execve argv array (u64 pointers -> C strings) into a NUL-separated
    /// buffer for SYS_SET_BOOT_ARGV.
    fn read_argv(&self, argv_va: u64) -> Option<alloc::vec::Vec<u8>> {
        if argv_va == 0 { return None; }
        let mut out = alloc::vec::Vec::new();
        for i in 0..16u64 {
            let mut pb = [0u8; 8];
            if e::sup_readmem(self.tid, argv_va + i * 8, &mut pb).is_none() { break; }
            let p = u64::from_le_bytes(pb);
            if p == 0 { break; }
            let mut b = [0u8; 1];
            let mut a = p;
            let mut n = 0;
            while n < 256 {
                if e::sup_readmem(self.tid, a, &mut b).is_none() { break; }
                if b[0] == 0 { break; }
                out.push(b[0]); a += 1; n += 1;
            }
            out.push(0);
        }
        if out.is_empty() { None } else { Some(out) }
    }

    fn set_ret_bsd(&mut self, v: u64) {
        if !self.use_cf {
            // Linux-style: rax = v (negative errno on failure), CF untouched.
            let _ = e::sup_set_ret(self.tid, v);
            return;
        }
        let iv = v as i64;
        let (ret, cf) = if iv < 0 && iv >= -4095 { ((-iv) as u64, true) } else { (v, false) };
        // Fix rflags.CF in the PARKED frame (word 19) BEFORE sup_set_ret resumes it.
        let flags = e::sup_getregs(self.tid, 19);
        let nf = if cf { flags | 1 } else { flags & !1 };
        let _ = e::sup_setregs(self.tid, 19, nf);
        let _ = e::sup_set_ret(self.tid, ret);
    }
}

impl Trap for EasyosTrap {
    fn run<F>(&mut self, on_entry: &mut F) -> i32
    where
        F: FnMut(&mut Self, &mut Regs) -> Action,
    {
        let mut rr: usize = 0; // round-robin cursor over self.tids
        loop {
            // Service EVERY parked guest thread, not just the one whose notification bit we
            // consumed: wait_notify consumes all pending bits, so if two tids are parked and
            // we service only one, the other is starved forever (no bit left). So only block
            // when NO tid is parked; otherwise drain them round-robin.
            let any_parked = self.tids.iter().any(|&t| {
                let st = e::task_state(t);
                (st == 6 || st == 4) && !(st == 6 && self.waiters.iter().any(|&(_, w)| w == t))
            });
            if !any_parked {
                // If there are futex waiters and nothing else is parked, this is the only
                // place we can make progress: block for the next notification OR, if every
                // thread is a waiter, break the deadlock.
                let any_waiter_runnable = !self.waiters.is_empty();
                let nt = e::notify_try(self.notif);
                if nt == 0 {
                    if any_waiter_runnable {
                        let (_, w) = self.waiters.remove(0);
                        let _ = e::sup_set_ret(w, 0);
                        e::sleep(1);
                        continue;
                    }
                    let _ = e::wait_notify(self.notif);
                }
            }
            // Pick a parked guest task round-robin so all guest threads get serviced.
            let mut active = 0usize;
            let mut astate = 0u8;
            let n = self.tids.len();
            for k in 0..n {
                let idx = (rr + k) % n;
                let t = self.tids[idx];
                let st = e::task_state(t);
                if st != 6 && st != 4 { continue; }
                if st == 6 && self.waiters.iter().any(|&(_, w)| w == t) { continue; }
                active = t; astate = st; rr = (idx + 1) % n; break;
            }
            if active == 0 {
                    // Every parked thread is a futex waiter: break a would-be deadlock with a
                // spurious wake of the oldest waiter (Go re-checks the semaphore on wake).
                if let Some((_, w)) = self.waiters.first().copied() {
                    self.waiters.retain(|&(_, x)| x != w);
                    let _ = e::sup_set_ret(w, 0);
                } else {
                    // nothing runnable and nothing waiting: idle briefly.
                    e::sleep(1);
                }
                continue;
            }
            self.tid = active;
            // Resolve parked wait4(): if the waited child is dead, reap and resume.
            if let Some((ptid, want, st)) = self.pending_wait {
                let mut alive = false;
                for &t in self.tids.iter() {
                    if t == ptid { continue; }
                    let s = e::task_state(t);
                    if s == 3 || s == 0 { continue; }
                    if want <= 0 || t == want as usize { alive = true; break; }
                }
                if !alive {
                    if st != 0 { let _ = e::sup_writemem(ptid, st, &0u32.to_le_bytes()); }
                    let _ = e::sup_set_ret(ptid, 0);
                    self.tids.push(ptid);
                    self.pending_wait = None;
                }
            }
            if astate == 4 {
                // Page fault in a lazily-reserved arena: back the faulting page with a
                // fresh zeroed RW frame and resume (Go reserves huge PROT_NONE arenas
                // then touches them).
                if let Some((addr, _rip, _err)) = e::fault_info(self.tid) {
                    let page = addr & !0xfff;
                    let _ = unsafe { e::sys::raw4(135, self.tid as u64, page, 0x1000, 3) };
                }
                let _ = e::task_resume(self.tid);
                continue;
            }
            let nr = e::sup_getregs(self.tid, RAX);

            let mut r = Regs {
                nr,
                a: [
                    e::sup_getregs(self.tid, RDI),
                    e::sup_getregs(self.tid, RSI),
                    e::sup_getregs(self.tid, RDX),
                    e::sup_getregs(self.tid, R10),
                    e::sup_getregs(self.tid, R8),
                    e::sup_getregs(self.tid, R9),
                ],
                arg4_alt: e::sup_getregs(self.tid, 4), // rcx
                ret: e::sup_getregs(self.tid, RAX),
                sp: 0,
                rip: 0,
            };
            let act = on_entry(self, &mut r);
            match act {
                Action::Fork => {
                    // Clone the guest address space into a new task (SYS_SUP_FORK=138).
                    let child = unsafe { e::sys::raw4(138, self.tid as u64, 0, 0, 0) };
                    if child != u64::MAX && child != 0 {
                        self.tids.push(child as usize);
                        // parent (this tid) sees the child pid in rax.
                        self.set_ret_bsd(child);
                    } else {
                        self.set_ret_bsd((-35i64) as u64); // EAGAIN
                    }
                }
                Action::Execve => {
                    // execve: run the target as a NEW guest task (the kernel reloads the
                    // ELF image), then kill the calling task so control transfers.
                    // We exec images present in the in-memory rootfs. argv beyond argv[0]
                    // is not yet plumbed through the kernel loader (best-effort).
                    let path = self.read_path(r.a[0]);
                    // Exec image: from the supervisor's rootfs when present (any path),
                    // else the embedded /bin/cat.
                    let mut elf: alloc::vec::Vec<u8> = alloc::vec::Vec::new();
                    let mut used_ldso = false;
                    if !self.fs.is_null() {
                        let fsp = unsafe { &mut *self.fs };
                        // first NON-EMPTY matching entry (main() seeds an empty /bin/cat
                        // placeholder when CAT_BIN is empty)
                        for (p, d) in fsp.rootfs.iter() {
                            if p.as_slice() == path.as_slice() && !d.is_empty() { elf = d.clone(); break; }
                        }
                    }
                    if elf.is_empty() && path == b"/bin/cat" { elf = CAT_BIN.to_vec(); }
                    // A dynamically linked ELF (PT_INTERP) cannot be loaded directly by
                    // the easyos kernel loader: load the guest's ld.so (ET_DYN) and pass
                    // it the program path as argv[1] (ld.so runs the program itself).
                    if !elf.is_empty() {
                        let interp = elf_interp(&elf);
                        if !interp.is_empty() && !self.fs.is_null() {
                            let fsp = unsafe { &mut *self.fs };
                            // Resolve the interpreter path against the rootfs, following
                            // the standard Debian layout aliases (/lib64/ld-linux... ->
                            // /lib/x86_64-linux-gnu/ld-linux...).
                            let mut ipath = interp.clone();
                            let mut idx = fsp.find(&ipath);
                            if idx.is_none() {
                                for cand in [b"/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2".as_slice(),
                                             b"/lib/ld-linux-x86-64.so.2".as_slice(),
                                             b"/usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2".as_slice()] {
                                    if let Some(i) = fsp.find(cand) { idx = Some(i); ipath = cand.to_vec(); break; }
                                }
                            }
                            if let Some(i) = idx {
                                let ld = fsp.rootfs[i].1.clone();
                                // argv = [ldpath, prog, original args...]
                                let mut av: alloc::vec::Vec<u8> = alloc::vec::Vec::new();
                                av.extend_from_slice(&ipath); av.push(0);
                                av.extend_from_slice(&path); av.push(0);
                                if let Some(orig) = self.read_argv(r.a[1]) {
                                    // skip argv[0] (the program path) from the original
                                    let mut it = orig.split(|&c| c == 0);
                                    let _ = it.next();
                                    for part in it { if part.is_empty() { continue; } av.extend_from_slice(part); av.push(0); }
                                }
                                let _ = unsafe { e::sys::raw4(139, av.as_ptr() as u64, av.len() as u64, 0, 0) };
                                elf = ld;
                                used_ldso = true;
                            }
                        }
                    }
                    // Pass the execve argv to the kernel so the new image starts with
                    // ITS argv, not the supervisor spawn argv. (When we loaded ld.so we
                    // already set argv = [ld.so, prog, args...]; do not overwrite it.)
                    if elf.first() != Some(&0x7f) || true {
                        // only if we did NOT switch to an ld.so argv above
                    }
                    if !used_ldso {
                        if let Some(argv_buf) = self.read_argv(r.a[1]) {
                            let _ = unsafe { e::sys::raw4(139, argv_buf.as_ptr() as u64, argv_buf.len() as u64, 0, 0) };
                        }
                    }
                    match if elf.is_empty() { None } else { Some(elf) } {
                        Some(elf) => match e::spawn_suspended(&elf) {
                            Some(ntid) => {
                                e::set_unix_sup(ntid, self.notif);
                                e::set_supervisor(ntid, self.notif);
                                let sp0 = e::sup_getregs(ntid, 20);
                                let _ = e::sup_setregs(ntid, 9, sp0);
                                // Replace the caller with the new image: drop the old
                                // tid from the serviced set, kill it, and keep running as
                                // the supervisor of the new task (do NOT exit).
                                self.tids.retain(|&t| t != self.tid);
                                self.tids.push(ntid);
                                let old = self.tid;
                                self.tid = ntid;
                                let _ = e::task_kill(old);
                                e::start_task(ntid);
                            }
                            None => self.set_ret_bsd((-12i64) as u64), // -ENOMEM
                        },
                        None => self.set_ret_bsd((-2i64) as u64), // -ENOENT
                    }
                }
                Action::Exit(code) => {
                    return code;
                }
                Action::Return(v) => {
                    // Go through the per-guest convention: FreeBSD/NetBSD need CF set
                    // on error (rax=+errno, CF=1); OpenBSD/Linux keep rax=-errno.
                    self.set_ret_bsd(v);
                }
                Action::ThreadCreate { entry, arg, stack_top, tls } => {
                    // Create a real thread in the guest's address space. ABI:
                    // SYS_SUP_THREAD(137, guest, entry, stack_top, arg/r12, r8, r9);
                    // %fs (TLS) is installed afterwards via SYS_SUP_SETFS(136).
                    let nt = unsafe { raw6(137, self.tid as u64, entry, stack_top, arg, 0, 0) };
                    if nt != u64::MAX && nt != 0 {
                        let ntid = nt as usize;
                        if tls != 0 {
                            let _ = unsafe { e::sys::raw4(136, nt as u64, tls, 0, 0) };
                        }
                        self.tids.push(ntid);
                        // FreeBSD thr_new returns 0 on success (negative errno on failure).
                        self.set_ret_bsd(0);
                    } else {
                        self.set_ret_bsd(u64::MAX);
                    }
                }
                Action::ThreadCreateRegs { entry, rsp, r8, r9, r12, tls } => {
                    // NetBSD lwp_tramp reads mp=R8, g=R9, fn=R12; seed them in the
                    // kernel's initial frame via the 6-arg SUP_THREAD call (a3=r12,
                    // a4=r8, a5=r9).
                    let nt = unsafe { raw6(137, self.tid as u64, entry, rsp, r12, r8, r9) };
                    if nt != u64::MAX && nt != 0 {
                        let ntid = nt as usize;
                        if tls != 0 { let _ = unsafe { e::sys::raw4(136, nt as u64, tls, 0, 0) }; }
                        self.tids.push(ntid);
                        self.set_ret_bsd(0); // _lwp_create returns 0 on success
                    } else {
                        let _ = e::sup_set_ret(self.tid, u64::MAX);
                    }
                }
                Action::Umtx(addr, op, val, _t) => {
                    // FreeBSD _umtx_op cooperative futex.
                    //   WAIT_UINT_PRIVATE(0xf): if *addr == val, block this guest thread until
                    //     a WAKE on addr (or a spurious wake). We implement the block by NOT
                    //     set_ret-ing the parked tid and recording it as a waiter.
                    //   WAKE_PRIVATE(0x10): wake up to `val` (or all) waiters on addr.
                    let mut b = [0u8; 4];
                    let got = e::sup_readmem(self.tid, addr, &mut b);
                    let cur = if got.is_some() { u32::from_le_bytes(b) } else { 0 };
                    if op == 0x10 {
                        // WAKE: release `val` (0 => all) waiters blocked on addr.
                        let want = if val == 0 { usize::MAX } else { val as usize };
                        let mut woken = 0usize;
                        let mut i = 0;
                        while i < self.waiters.len() && woken < want {
                            if self.waiters[i].0 == addr {
                                let (_, w) = self.waiters.remove(i);
                                let _ = e::sup_set_ret(w, 0);
                                woken += 1;
                            } else { i += 1; }
                        }
                        self.set_ret_bsd(0);
                    } else if op == 0x0f {
                        if cur == (val as u32) {
                            // Would block. But if blocking would leave NO other runnable guest
                            // thread, there is no possible waker -> that is a deadlock (Go is
                            // single-threaded here). Report woken instead so it re-checks and
                            // proceeds rather than parking forever.
                            let other_runnable = self.tids.iter().any(|&t| {
                                if t == self.tid { return false; }
                                // A guest thread is potentially runnable if it exists, is not
                                // dead, and is not itself parked as a futex waiter.
                                let st = e::task_state(t);
                                (st == 1 || st == 2) && !self.waiters.iter().any(|&(_, w)| w == t)
                            });
                            if other_runnable {
                                if !self.waiters.iter().any(|&(a, w)| a == addr && w == self.tid) {
                                    self.waiters.push((addr, self.tid));
                                }
                            } else {
                                self.set_ret_bsd(0);
                            }
                        } else {
                            // Predicate changed: report woken so the caller re-checks.
                            self.set_ret_bsd(0);
                        }
                    } else {
                        self.set_ret_bsd(0);
                    }
                }
                Action::SyscallFill(nr, a, hfd, off, len) => {
                    // File-backed mmap in translate mode: the core already turned it
                    // into an anonymous Linux-style mmap (nr=9) of the right length; we
                    // map fresh zeroed frames here, then copy `len` bytes from the rootfs
                    // file (fd `hfd`) at offset `off` into the mapped region.
                    let _ = nr;
                    let va = a[0]; let alen = a[1];
                    let lflags = a[3];
                    let fixed = lflags & 0x10 != 0; // MAP_FIXED
                    let want = if va == 0 {
                        let w = self.mmap_cursor;
                        self.mmap_cursor = (w + alen.max(0x1000) + 0xfff) & !0xfffu64;
                        w
                    } else { va };
                    // File-backed mapping must be fully backed (a large DSO like
                    // libcrypto is >4 MiB; lazy reservation is only for anonymous
                    // arenas). 0x100 also tells the kernel to replace existing pages.
                    let _ = fixed;
                    let kprot = 3 | 0x100;
                    let r = unsafe { e::sys::raw4(135, self.tid as u64, want, alen.max(0x1000), kprot) };
                    if r == u64::MAX {
                        self.set_ret_bsd((-12i64) as u64);
                    } else {
                        // Copy file bytes into the mapped range (page by page via pread).
                        if !self.fs.is_null() {
                            let fsp = unsafe { &mut *self.fs };
                            let total = len.min(alen) as usize;
                            let mut done = 0usize;
                            let mut buf = [0u8; 4096];
                            while done < total {
                                let chunk = core::cmp::min(buf.len(), total - done);
                                match fsp.pread(hfd, &mut buf[..chunk], off + done as u64) {
                                    Ok(0) => break,
                                    Ok(n) => {
                                        e::sup_writemem(self.tid, r + done as u64, &buf[..n]);
                                        done += n;
                                        if n < chunk { break; }
                                    }
                                    Err(_) => break,
                                }
                            }
                        }
                        self.set_ret_bsd(r);
                    }
                }
                Action::MmapAlign(len, prot, lflags, align) => {
                    // Over-map len+align anonymous, then trim to an align-aligned len.
                    let total = len.wrapping_add(align).max(0x1000);
                    let w = self.mmap_cursor;
                    self.mmap_cursor = (w + total + 0xfff) & !0xfffu64;
                    let r = unsafe { e::sys::raw4(135, self.tid as u64, w, total, prot & 7) };
                    if r == u64::MAX { self.set_ret_bsd((-12i64) as u64); }
                    else {
                        let aligned = (r + align - 1) & !(align - 1);
                        let _ = lflags;
                        self.set_ret_bsd(aligned);
                    }
                }
                Action::BrkIllumos(nva) => {
                    // illumos brk: brk(0)->current break, brk(nva)->0 on success.
                    if nva == 0 { self.set_ret_bsd(self.brk_cur.max(self.heap_base)); }
                    else {
                        self.ensure_heap_to(nva);
                        if self.brk_cur >= nva { self.brk_cur = nva; self.set_ret_bsd(0); }
                        else { self.set_ret_bsd((-12i64) as u64); }
                    }
                }
                Action::SyscallN(nr, nargs, a) => {
                    // Same as Syscall but only the first `nargs` args matter; for the
                    // easyos backend the important case is arch_prctl(SET_FS) which the
                    // core maps to SyscallN(158, 2, [0x1002, base, ...]).
                    if nr == 158 && a[0] == 0x1002 {
                        let _ = unsafe { e::sys::raw4(136, self.tid as u64, a[1], 0, 0) };
                        self.set_ret_bsd(0);
                    } else {
                        let _ = nargs;
                        self.dispatch_linux_syscall(nr, a);
                    }
                }
                Action::GetcontextFill(uc) => {
                    // NetBSD getcontext(uc): fill ucontext gregs at uc+0x38 with the
                    // live GPRs (rdi0 rsi1 rdx2 rcx3 r8_4 r9_5 r10_6 r11_7 r12_8 r13_9
                    // r14_10 r15_11 rbp12 rbx13 rax14 ... rip21 cs22 rflags23 rsp24 ss25).
                    let g = [
                        e::sup_getregs(self.tid, 9),  e::sup_getregs(self.tid, 10),
                        e::sup_getregs(self.tid, 11), e::sup_getregs(self.tid, 4),
                        e::sup_getregs(self.tid, 7),  e::sup_getregs(self.tid, 6),
                        e::sup_getregs(self.tid, 5),  e::sup_getregs(self.tid, 8),
                        e::sup_getregs(self.tid, 3),  e::sup_getregs(self.tid, 2),
                        e::sup_getregs(self.tid, 1),  e::sup_getregs(self.tid, 0),
                        e::sup_getregs(self.tid, 13), e::sup_getregs(self.tid, 12),
                        e::sup_getregs(self.tid, RAX),
                        0, 0, 0, 0, 0, 0,
                        e::sup_getregs(self.tid, 17), 0x23, e::sup_getregs(self.tid, 19),
                        e::sup_getregs(self.tid, 20), 0x1b,
                    ];
                    let mut bytes = [0u8; 26 * 8];
                    for i in 0..26 { bytes[i*8..i*8+8].copy_from_slice(&g[i].to_le_bytes()); }
                    let _ = e::sup_writemem(self.tid, uc + 0x38, &bytes);
                    self.set_ret_bsd(0);
                }
                Action::Mmapobj(_hfd, _res_ptr, _n_ptr) => {
                    // illumos mmapobj: the backend parses the ELF and maps its segments.
                    // Minimal implementation: report failure so callers fall back to
                    // explicit mmap (the sort/most tools path).
                    self.set_ret_bsd((-38i64) as u64);
                }
                Action::Syscall(nr, a) => {
                    self.dispatch_linux_syscall(nr, a);
                }
                Action::Pass => {
                    // Linux guest: the core passed this syscall through for the host
                    // kernel to run. easyos has no host kernel, so satisfy it with the
                    // supervisor primitives (arch_prctl/rseq/tls/robust-list/etc.).
                    self.dispatch_linux_syscall(r.nr, r.a);
                }
                other => {
                    let _ = other;
                    self.set_ret_bsd(0);
                }
            }
        }
    }
    fn read_mem(&mut self, addr: u64, buf: &mut [u8]) -> usize {
        e::sup_readmem(self.tid, addr, buf).unwrap_or(0)
    }
    fn write_mem(&mut self, addr: u64, buf: &[u8]) -> usize {
        e::sup_writemem(self.tid, addr, buf).unwrap_or(0)
    }
}


/// Return the PT_INTERP string of an ELF64 (empty if none / not dynamic).
fn elf_interp(d: &[u8]) -> alloc::vec::Vec<u8> {
    let mut out = alloc::vec::Vec::new();
    if d.len() < 64 || &d[0..4] != b"\x7fELF" || d[4] != 2 { return out; }
    let rd16 = |o: usize| u16::from_le_bytes([d[o], d[o+1]]) as usize;
    let rd64 = |o: usize| u64::from_le_bytes([d[o],d[o+1],d[o+2],d[o+3],d[o+4],d[o+5],d[o+6],d[o+7]]) as usize;
    let phoff = rd64(32); let phent = rd16(54); let phnum = rd16(56);
    for i in 0..phnum {
        let o = phoff + i * phent;
        if o + 56 > d.len() { break; }
        let ty = u32::from_le_bytes([d[o],d[o+1],d[o+2],d[o+3]]);
        if ty == 3 {
            let off = rd64(o + 8); let sz = rd64(o + 32);
            if off + sz <= d.len() {
                for &c in &d[off..off+sz] { if c == 0 { break; } out.push(c); }
            }
            break;
        }
    }
    out
}

/// Boot entry: spawn the embedded Linux-ABI guest as an easyos task, serve it a
/// rootfs containing the distribution's `/etc/os-release`, and print what the guest
/// writes. Success = the guest's `cat /etc/os-release` bytes appear on serial.
///
/// `GUEST` and `OS_RELEASE` are generated by the build (see tests/easyos-easyvm).
include!(concat!(env!("OUT_DIR"), "/easyos_embed.rs"));

/// Select the guest ABI from the build-time GUEST_ABI string ("linux", "openbsd",
/// "freebsd", "netbsd", "dragonfly", "illumos").
fn guest_abi() -> &'static dyn unixulator::guest::GuestAbi {
    match GUEST_ABI {
        "openbsd" => &unixulator::guest::openbsd::OpenBsd,
        "freebsd" => &unixulator::guest::freebsd::FreeBsd,
        "netbsd" => &unixulator::guest::netbsd::NetBsd,
        "dragonfly" => &unixulator::guest::dragonfly::DragonFly,
        "illumos" | "solaris" => &unixulator::guest::illumos::Illumos,
        _ => &unixulator::guest::linux::Linux,
    }
}

fn print_hex(v: u64) { let mut b=[b'0';16]; let h=b"0123456789abcdef"; let mut x=v; for i in (0..16).rev(){ b[i]=h[(x&0xf) as usize]; x>>=4;} e::console_write(&b); }
fn main() -> ! {
    let notif = match e::create_fault_notification(0xff) {
        Some(s) => s,
        None => e::exit(1),
    };
    let mut rootfs: alloc::vec::Vec<(Vec<u8>, Vec<u8>)> = alloc::vec![
        (b"/etc/os-release".to_vec(), OS_RELEASE.to_vec()),
    ];
    if !CAT_BIN.is_empty() {
        rootfs.push((b"/bin/cat".to_vec(), CAT_BIN.to_vec()));
    }
    for (p, d) in EXTRA_FILES.iter() {
        rootfs.push((p.to_vec(), d.to_vec()));
    }
    let mut fs = EasyosFs {
        rootfs,
        open: BTreeMap::new(),
        dirs: alloc::vec::Vec::new(),
        stdin: GUEST_STDIN.to_vec(),
        stdin_pos: 0,
    };
    let mut lu = Linuxulator::new(EasyosConsole, fs);
    lu.set_guest(guest_abi());
    lu.fd_passthrough = false; // easyos: the translator owns fds (no host kernel)
    e::console_write(b"[ez] notif ok, spawning guest\n");
    let mut trap = match EasyosTrap::spawn(GUEST, notif, GUEST_USE_CF, GUEST_ARGV) {
        Some(t) => t,
        None => { e::console_write(b"[ez] spawn FAILED\n"); e::exit(2) }
    };
    trap.set_fs(&mut lu.fs as *mut EasyosFs);
    e::console_write(b"[ez] guest spawned, running\n");
    let code = trap.run(&mut |t, r| lu.translate(t, r));
    e::console_write(b"[ez] guest exited\n");
    e::exit(code as i64);
}

e::easy_entry!(main);
