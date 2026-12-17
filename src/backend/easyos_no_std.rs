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
    /// fd 0 stdin bytes and read cursor (fed to the guest; empty = EOF). The supervisor
    /// can preload this (e.g. from the guest's argv/script) so real tools that read stdin
    /// (cat, ed, sort, ...) work under easyos with no host kernel.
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
}

impl EasyosTrap {
    pub fn spawn(guest: &[u8], notif: usize) -> Option<Self> {
        let tid = e::spawn_suspended(guest)?;
        e::set_unix_sup(tid, notif);
        e::start_task(tid);
        Some(EasyosTrap { tid, notif })
    }
}

impl Trap for EasyosTrap {
    fn run<F>(&mut self, on_entry: &mut F) -> i32
    where
        F: FnMut(&mut Self, &mut Regs) -> Action,
    {
        loop {
            let _ = e::wait_notify(self.notif);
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
            };
            let act = on_entry(self, &mut r);
            match act {
                Action::Exit(code) => {
                    // Do NOT resume the guest: it asked to exit, so leave it parked
                    // (the kernel tears it down when the supervisor returns). Resuming
                    // would run it past exit() into garbage.
                    return code;
                }
                Action::Return(v) => {
                        let _ = e::sup_set_ret(self.tid, v);
                }
                _ => {
                    // Rewrite/Syscall/Pass: easyos has no host kernel to re-run a
                    // rewritten syscall, so satisfy what we can; for unsupported ones
                    // return 0. (Full fork/exec on easyos is future work.)
                    let _ = e::sup_set_ret(self.tid, 0);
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

fn main() -> ! {
    let notif = match e::create_fault_notification(0xff) {
        Some(s) => s,
        None => e::exit(1),
    };
    let mut fs = EasyosFs {
        rootfs: alloc::vec![(b"/etc/os-release".to_vec(), OS_RELEASE.to_vec())],
        open: BTreeMap::new(),
    };
    let mut lu = Linuxulator::new(EasyosConsole, fs);
    lu.set_guest(&unixulator::guest::linux::Linux);
    lu.fd_passthrough = false; // easyos: the translator owns fds (no host kernel)
    e::console_write(b"[ez] notif ok, spawning guest\n");
    let mut trap = match EasyosTrap::spawn(GUEST, notif) {
        Some(t) => t,
        None => { e::console_write(b"[ez] spawn FAILED\n"); e::exit(2) }
    };
    e::console_write(b"[ez] guest spawned, running\n");
    let code = trap.run(&mut |t, r| lu.translate(t, r));
    e::console_write(b"[ez] guest exited\n");
    e::exit(code as i64);
}

e::easy_entry!(main);
