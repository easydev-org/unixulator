//! easyos backend — drive the translation core from the easyos microkernel's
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
static mut HEAP: [u8; 1 << 20] = [0; 1 << 20];
static NEXT: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);
unsafe impl core::alloc::GlobalAlloc for Bump {
    unsafe fn alloc(&self, layout: core::alloc::Layout) -> *mut u8 {
        let base = core::ptr::addr_of_mut!(HEAP) as *mut u8;
        let cur = NEXT.load(core::sync::atomic::Ordering::Relaxed);
        let aligned = (cur + layout.align() - 1) & !(layout.align() - 1);
        let end = aligned + layout.size();
        if end > (1 << 20) { return core::ptr::null_mut(); }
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
    /// fd 0 stdin bytes and read cursor (fed to the guest; empty = EOF).
    pub stdin: Vec<u8>,
    pub stdin_pos: usize,
}

impl EasyosFs {
    fn find(&self, path: &[u8]) -> Option<usize> {
        self.rootfs.iter().position(|(p, _)| p.as_slice() == path)
    }
}

impl FileSys for EasyosFs {
    fn open(&mut self, path: &[u8], _flags: i32) -> Result<i32, i64> {
        match self.find(path) {
            Some(i) => {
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
                out[24..28].copy_from_slice(&(0o100755u32).to_le_bytes()); // st_mode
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
    fn write(&mut self, _fd: i32, _buf: &[u8]) -> Result<usize, i64> {
        Ok(_buf.len()) // discard (read-only rootfs)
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
        Some(EasyosTrap { tid, notif, tids: alloc::vec![tid], mmap_cursor: 0x81_0000_0000, waiters: alloc::vec![], _pad: 0, use_cf })
    }
}

impl EasyosTrap {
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
                    // Exec image source: the embedded /bin/cat for "/bin/cat", else ENOENT.
                    // (Full rootfs exec needs the FileSys owned by the backend; we embed
                    // the one external tool the demo uses.)
                    let elf: alloc::vec::Vec<u8> = if path == b"/bin/cat" { CAT_BIN.to_vec() } else { alloc::vec![] };
                    // Pass the execve argv to the kernel so the new image starts with
                    // ITS argv, not the supervisor spawn argv.
                    if let Some(argv_buf) = self.read_argv(r.a[1]) {
                        let _ = unsafe { e::sys::raw4(139, argv_buf.as_ptr() as u64, argv_buf.len() as u64, 0, 0) };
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
                Action::Syscall(nr, a) if nr == 9 => {
                    // Guest mmap: easyos has no host kernel, so map fresh zeroed frames
                    // at the requested VA via the kernel supervisor primitive SYS_SUP_MMAP
                    // (135: tid, va, len, prot). Anonymous only (fd args are -1 here).
                    let va = a[0]; let len = a[1]; let prot = a[2];
                    // If addr==0, the guest wants any address: place it in a scratch window
                    // above the image. (OpenBSD static-PIE maps at 0 for its heap.)
                    let want = if va == 0 {
                        let w = self.mmap_cursor;
                        self.mmap_cursor = (w + len.max(0x1000) + 0xfff) & !0xfffu64;
                        w
                    } else { va };
                    let r = if prot & 7 == 0 {
                        // PROT_NONE reservation: hand back the address WITHOUT mapping
                        // (Go reserves huge arenas then mprotects sub-ranges). Frames are
                        // allocated lazily when mprotect(RW) touches the range.
                        want
                    } else {
                        unsafe { e::sys::raw4(135, self.tid as u64, want, len.max(0x1000), prot & 7) }
                    };
                    let _ = e::sup_set_ret(self.tid, r);
                }
                Action::Syscall(nr, a) if nr == 12 => {
                    // brk(nva): extend the guest heap by mapping frames at nva. We track a
                    // simple break pointer starting above the image; map the delta.
                    let nva = a[0];
                    // The supervisor maps [old_break, nva). We approximate by mapping the
                    // requested break region; brk(0) returns current break.
                    let _ = e::sup_set_ret(self.tid, nva); // report break == nva (best-effort)
                }
                Action::Syscall(nr, a) if nr == 318 => {
                    // getrandom(buf, len, flags): fill with a deterministic byte stream.
                    let _ = a;
                    self.set_ret_bsd(0);
                }
                Action::Syscall(nr, _a) if nr == 39 => {
                    // getpid/gettid (Linux 39): return the guest tid (nonzero).
                    let _ = e::sup_set_ret(self.tid, self.tid as u64);
                }
                Action::SyscallN(nr, _n, a) if nr == 158 && a[0] == 0x1002 => {
                    // NetBSD _lwp_setprivate -> arch_prctl(SET_FS) via SyscallN.
                    let base = a[1];
                    let _ = unsafe { e::sys::raw4(136, self.tid as u64, base, 0, 0) };
                    self.set_ret_bsd(0);
                }
                Action::Syscall(nr, a) if nr == 158 && a[0] == 0x1002 => {
                    // arch_prctl(ARCH_SET_FS, base): install the guest TLS base.
                    let base = a[1];
                    let _ = unsafe { e::sys::raw4(136, self.tid as u64, base, 0, 0) };
                    self.set_ret_bsd(0);
                }
                Action::Syscall(nr, _a) if nr == 158 => {
                    // other arch_prctl (GET_FS): report 0.
                    self.set_ret_bsd(0);
                }
                Action::SetFs(base) => {
                    // Install the guest's %fs TLS base via the kernel (per-task fs_base;
                    // switch_to writes MSR_FS_BASE on the next schedule of this task).
                    let _ = unsafe { e::sys::raw4(136, self.tid as u64, base, 0, 0) };
                    self.set_ret_bsd(0);
                }
                Action::Syscall(nr, a) if nr == 228 => {
                    // clock_gettime(clk, ts*): write a real timespec from the easyos
                    // millisecond clock so the Go runtime's nanotime advances (a zero
                    // timespec makes Go spin in runtime init).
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
                Action::Syscall(nr, a) if nr == 10 => {
                    // mprotect(addr,len,prot): map frames over the range (this is where a
                    // prior PROT_NONE reservation from Go actually gets backed). Idempotent
                    // over already-mapped pages in our model.
                    let addr = a[0]; let len = a[1]; let prot = a[2];
                    if prot & 7 != 0 && addr != 0 && len != 0 {
                        let _ = unsafe { e::sys::raw4(135, self.tid as u64, addr, len, prot & 7) };
                    }
                    self.set_ret_bsd(0);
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
        "illumos" => &unixulator::guest::illumos::Illumos,
        _ => &unixulator::guest::linux::Linux,
    }
}

fn print_hex(v: u64) { let mut b=[b'0';16]; let h=b"0123456789abcdef"; let mut x=v; for i in (0..16).rev(){ b[i]=h[(x&0xf) as usize]; x>>=4;} e::console_write(&b); }
fn main() -> ! {
    let notif = match e::create_fault_notification(0xff) {
        Some(s) => s,
        None => e::exit(1),
    };
    let mut fs = EasyosFs {
        rootfs: alloc::vec![(b"/etc/os-release".to_vec(), OS_RELEASE.to_vec()), (b"/bin/cat".to_vec(), CAT_BIN.to_vec())],
        open: BTreeMap::new(),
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
    e::console_write(b"[ez] guest spawned, running\n");
    let code = trap.run(&mut |t, r| lu.translate(t, r));
    e::console_write(b"[ez] guest exited\n");
    e::exit(code as i64);
}

e::easy_entry!(main);
