//! vDSO for linuxserver guests (Design D: no kernel clock page; the hardware
//! counter rdtsc is converted with the TSC frequency published in the
//! EASYINFO page, word 10).  `#![no_std]`, no runtime, no libc: this image is
//! mapped into arbitrary Linux guest processes.
#![no_std]
#![allow(clippy::missing_safety_doc)]

use core::arch::asm;
use core::panic::PanicInfo;

#[panic_handler]
fn panic(_: &PanicInfo) -> ! {
    loop {}
}

const EASYINFO_VA: u64 = 0x7f00_0000_8000;
const EASYINFO_MAGIC: u64 = 0x4541_5359_494e_464f; // "EASYINFO"
const EPOCH: u64 = 1704067200;

const CLOCK_REALTIME: i32 = 0;
const CLOCK_MONOTONIC: i32 = 1;
const CLOCK_MONOTONIC_RAW: i32 = 4;
const CLOCK_REALTIME_COARSE: i32 = 5;
const CLOCK_MONOTONIC_COARSE: i32 = 6;
const CLOCK_BOOTTIME: i32 = 7;

#[repr(C)]
pub struct Timespec {
    pub tv_sec: i64,
    pub tv_nsec: i64,
}
#[repr(C)]
pub struct Timeval {
    pub tv_sec: i64,
    pub tv_usec: i64,
}
#[repr(C)]
pub struct Timezone {
    pub tz_minuteswest: i32,
    pub tz_dsttime: i32,
}

#[inline(always)]
fn rdtsc() -> u64 {
    let lo: u32;
    let hi: u32;
    unsafe {
        asm!("rdtsc", out("eax") lo, out("edx") hi, options(nomem, nostack, preserves_flags));
    }
    ((hi as u64) << 32) | lo as u64
}

#[inline(always)]
fn tsc_hz() -> u64 {
    let p = EASYINFO_VA as *const u64;
    unsafe {
        if core::ptr::read_volatile(p) != EASYINFO_MAGIC {
            return 0;
        }
        core::ptr::read_volatile(p.add(10))
    }
}

#[inline(always)]
fn now_ns() -> u64 {
    let hz = tsc_hz();
    if hz == 0 {
        return 0;
    }
    let c = rdtsc();
    (c / hz) * 1_000_000_000 + ((c % hz) * 1_000_000_000) / hz
}

#[no_mangle]
pub extern "C" fn __vdso_clock_gettime(clk_id: i32, ts: *mut Timespec) -> i32 {
    if ts.is_null() {
        return -14;
    }
    let realtime = if clk_id == CLOCK_REALTIME || clk_id == CLOCK_REALTIME_COARSE {
        true
    } else if clk_id == CLOCK_MONOTONIC
        || clk_id == CLOCK_MONOTONIC_RAW
        || clk_id == CLOCK_MONOTONIC_COARSE
        || clk_id == CLOCK_BOOTTIME
        || clk_id == 2 // CLOCK_PROCESS_CPUTIME_ID: no per-process CPU clock; report mono time
        || clk_id == 3 // CLOCK_THREAD_CPUTIME_ID: ditto
    {
        false
    } else {
        return -22;
    };
    let ns = now_ns();
    let sec = ns / 1_000_000_000;
    unsafe {
        (*ts).tv_nsec = (ns - sec * 1_000_000_000) as i64;
        (*ts).tv_sec = (if realtime { sec + EPOCH } else { sec }) as i64;
    }
    0
}

#[no_mangle]
pub extern "C" fn __vdso_gettimeofday(tv: *mut Timeval, tz: *mut Timezone) -> i32 {
    if !tv.is_null() {
        let ns = now_ns();
        let sec = ns / 1_000_000_000;
        unsafe {
            (*tv).tv_sec = (sec + EPOCH) as i64;
            (*tv).tv_usec = ((ns - sec * 1_000_000_000) / 1000) as i64;
        }
    }
    if !tz.is_null() {
        unsafe {
            (*tz).tz_minuteswest = 0;
            (*tz).tz_dsttime = 0;
        }
    }
    0
}

#[no_mangle]
pub extern "C" fn __vdso_time(t: *mut i64) -> i64 {
    let ns = now_ns();
    let sec = (ns / 1_000_000_000 + EPOCH) as i64;
    if !t.is_null() {
        unsafe { *t = sec; }
    }
    sec
}

#[no_mangle]
pub extern "C" fn __vdso_clock_getres(clk_id: i32, res: *mut Timespec) -> i32 {
    if clk_id != CLOCK_REALTIME
        && clk_id != CLOCK_MONOTONIC
        && clk_id != CLOCK_MONOTONIC_RAW
        && clk_id != CLOCK_REALTIME_COARSE
        && clk_id != CLOCK_MONOTONIC_COARSE
        && clk_id != CLOCK_BOOTTIME
        && clk_id != 2
        && clk_id != 3
    {
        return -22;
    }
    if !res.is_null() {
        unsafe {
            (*res).tv_sec = 0;
            (*res).tv_nsec = 1;
        }
    }
    0
}

#[no_mangle]
pub extern "C" fn __vdso_getcpu(cpu: *mut u32, node: *mut u32, _tcache: *mut u8) -> i32 {
    if !cpu.is_null() {
        unsafe { *cpu = 0; }
    }
    if !node.is_null() {
        unsafe { *node = 0; }
    }
    0
}
