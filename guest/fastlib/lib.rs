//! fastlib — guest-side fast path (LD_PRELOAD) for linuxserver.
//!
//! Identity calls (getpid/getuid/...) need no syscall: linuxserver publishes
//! them in the EASYINFO page mapped in every process (pid/ppid/uid/.../tsc hz).
//! Stateless queries (uname/getrlimit) are answered from constants.  Falls back
//! to raw syscalls when the page is absent.  `#![no_std]`, no libc.
#![no_std]

use core::arch::asm;
use core::panic::PanicInfo;

#[panic_handler]
fn panic(_: &PanicInfo) -> ! {
    loop {}
}

const EASYINFO_VA: u64 = 0x7f00_0000_8000;
const EASYINFO_MAGIC: u64 = 0x4541_5359_494e_464f;

const I_MAGIC: usize = 0;
const I_PID: usize = 1;
const I_PPID: usize = 2;
const I_UID: usize = 3;
const I_GID: usize = 4;
const I_EUID: usize = 5;
const I_EGID: usize = 6;
const I_TID: usize = 7;
const I_PAGESZ: usize = 8;

#[inline(always)]
fn info_ok() -> bool {
    unsafe { core::ptr::read_volatile(EASYINFO_VA as *const u64) == EASYINFO_MAGIC }
}
#[inline(always)]
fn info(i: usize) -> u64 {
    unsafe { core::ptr::read_volatile((EASYINFO_VA as *const u64).add(i)) }
}

#[inline(always)]
fn sc0(n: u64) -> i64 {
    let r: i64;
    unsafe {
        asm!("syscall", inlateout("rax") n => r, out("rcx") _, out("r11") _, options(nostack));
    }
    r
}
#[inline(always)]
fn sc3(n: u64, a: u64, b: u64, c: u64) -> i64 {
    let r: i64;
    unsafe {
        asm!("syscall", inlateout("rax") n => r, in("rdi") a, in("rsi") b, in("rdx") c,
             out("rcx") _, out("r11") _, options(nostack));
    }
    r
}

#[no_mangle]
pub extern "C" fn getpid() -> i32 {
    if info_ok() { info(I_PID) as i32 } else { sc0(39) as i32 }
}
#[no_mangle]
pub extern "C" fn getppid() -> i32 {
    if info_ok() { info(I_PPID) as i32 } else { sc0(110) as i32 }
}
#[no_mangle]
pub extern "C" fn gettid() -> i32 {
    if info_ok() { info(I_TID) as i32 } else { sc0(186) as i32 }
}
#[no_mangle]
pub extern "C" fn getuid() -> u32 {
    if info_ok() { info(I_UID) as u32 } else { sc0(102) as u32 }
}
#[no_mangle]
pub extern "C" fn getgid() -> u32 {
    if info_ok() { info(I_GID) as u32 } else { sc0(104) as u32 }
}
#[no_mangle]
pub extern "C" fn geteuid() -> u32 {
    if info_ok() { info(I_EUID) as u32 } else { sc0(107) as u32 }
}
#[no_mangle]
pub extern "C" fn getegid() -> u32 {
    if info_ok() { info(I_EGID) as u32 } else { sc0(108) as u32 }
}
#[no_mangle]
pub extern "C" fn getpgrp() -> i32 {
    if info_ok() { info(I_PID) as i32 } else { sc0(111) as i32 }
}
#[no_mangle]
pub extern "C" fn getpgid(pid: i32) -> i32 {
    let _ = pid;
    if info_ok() { info(I_PID) as i32 } else { sc0(121) as i32 }
}
#[no_mangle]
pub extern "C" fn sched_getcpu() -> i32 { 0 }
#[no_mangle]
pub extern "C" fn getpagesize() -> i32 {
    if info_ok() { info(I_PAGESZ) as i32 } else { 4096 }
}

#[repr(C)]
pub struct Utsname {
    sysname: [u8; 65],
    nodename: [u8; 65],
    release: [u8; 65],
    version: [u8; 65],
    machine: [u8; 65],
    domainname: [u8; 65],
}

fn cp_str(d: &mut [u8; 65], s: &[u8]) {
    let mut i = 0;
    while i + 1 < 65 && i < s.len() {
        d[i] = s[i];
        i += 1;
    }
    if i < 65 { d[i] = 0; }
}

#[no_mangle]
pub extern "C" fn uname(u: *mut Utsname) -> i32 {
    if u.is_null() { return -14; }
    if !info_ok() { return sc3(63, u as u64, 0, 0) as i32; }
    unsafe {
        cp_str(&mut (*u).sysname, b"Linux");
        cp_str(&mut (*u).nodename, b"easyos");
        cp_str(&mut (*u).release, b"6.1.0-easyos");
        cp_str(&mut (*u).version, b"#1 SMP easyos");
        cp_str(&mut (*u).machine, b"x86_64");
        cp_str(&mut (*u).domainname, b"(none)");
    }
    0
}

#[repr(C)]
pub struct Rlimit { cur: u64, max: u64 }

#[no_mangle]
pub extern "C" fn getrlimit(resource: i32, rl: *mut Rlimit) -> i32 {
    if rl.is_null() { return -14; }
    if !info_ok() { return sc3(97, resource as u64, rl as u64, 0) as i32; }
    let v: u64 = match resource {
        3 => 8 * 1024 * 1024, // RLIMIT_STACK
        4 => 0,               // RLIMIT_CORE
        6 => 4096,            // RLIMIT_NPROC
        7 => 1024,            // RLIMIT_NOFILE
        10 => 8 * 1024 * 1024, // RLIMIT_LOCKS
        _ => u64::MAX,
    };
    unsafe {
        (*rl).cur = v;
        (*rl).max = v;
    }
    0
}

#[no_mangle]
pub extern "C" fn sched_yield() -> i32 { 0 }
