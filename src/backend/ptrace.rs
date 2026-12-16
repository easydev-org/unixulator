//! base-linux backend: a `PTRACE_SYSCALL` supervisor over a native Linux guest.
//!
//! The guest is exec'd as an ordinary Linux process (an unmodified ELF). We
//! `PTRACE_TRACEME` it before exec, trace every syscall entry/exit, and translate.
//! This is the base-linux analogue of the easyos `SET_SUPERVISOR` path.

use crate::trap::{Action, Regs, Trap};
use std::os::unix::process::CommandExt;
use std::process::{Child, Command};

pub struct PtraceTrap {
    child: Child,
    /// True between a syscall entry and its matching exit stop.
    in_syscall: bool,
    /// Set when we suppressed a syscall: the value to force into rax at the exit stop.
    suppress_ret: Option<u64>,
}

impl PtraceTrap {
    /// Spawn `prog args...` under a ptrace supervisor stopped at exec.
    pub fn spawn(prog: &str, args: &[String]) -> std::io::Result<Self> {
        let mut cmd = Command::new(prog);
        cmd.args(args);
        // SAFETY: `pre_exec` runs in the forked child before exec; PTRACE_TRACEME is
        // async-signal-safe and makes this child traceable by its parent.
        unsafe {
            cmd.pre_exec(|| {
                if libc::ptrace(
                    libc::PTRACE_TRACEME,
                    0,
                    0 as *mut libc::c_void,
                    0 as *mut libc::c_void,
                ) == -1
                {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let child = cmd.spawn()?;
        let mut status = 0i32;
        // SAFETY: valid pid, valid status pointer. First stop is the exec trap.
        unsafe {
            libc::waitpid(child.id() as i32, &mut status, 0);
            libc::ptrace(
                libc::PTRACE_SETOPTIONS,
                child.id() as i32,
                0 as *mut libc::c_void,
                libc::PTRACE_O_TRACESYSGOOD as *mut libc::c_void,
            );
        }
        Ok(PtraceTrap { child, in_syscall: true, suppress_ret: None })
    }

    fn pid(&self) -> i32 {
        self.child.id() as i32
    }

    fn getregs(&self) -> libc::user_regs_struct {
        // SAFETY: zeroed POD; PTRACE_GETREGS fills it for a stopped tracee.
        let mut r: libc::user_regs_struct = unsafe { std::mem::zeroed() };
        unsafe {
            libc::ptrace(
                libc::PTRACE_GETREGS,
                self.pid(),
                0 as *mut libc::c_void,
                &mut r as *mut _ as *mut libc::c_void,
            );
        }
        r
    }

    fn setregs(&self, r: &libc::user_regs_struct) {
        unsafe {
            libc::ptrace(
                libc::PTRACE_SETREGS,
                self.pid(),
                0 as *mut libc::c_void,
                r as *const _ as *mut libc::c_void,
            );
        }
    }
}

impl Trap for PtraceTrap {
    fn run<F>(&mut self, on_entry: &mut F) -> i32
    where
        F: FnMut(&mut Self, &mut Regs) -> Action,
    {
        loop {
            unsafe {
                libc::ptrace(
                    libc::PTRACE_SYSCALL,
                    self.pid(),
                    0 as *mut libc::c_void,
                    0 as *mut libc::c_void,
                );
            }
            let mut status = 0i32;
            if unsafe { libc::waitpid(self.pid(), &mut status, 0) } < 0 {
                return -1;
            }
            if libc::WIFEXITED(status) {
                return libc::WEXITSTATUS(status);
            }
            if libc::WIFSIGNALED(status) {
                return 128 + libc::WTERMSIG(status);
            }
            let sig = libc::WSTOPSIG(status);
            if sig != (libc::SIGTRAP | 0x80) {
                // Not a syscall stop: forward the signal and continue.
                unsafe {
                    libc::ptrace(
                        libc::PTRACE_SYSCALL,
                        self.pid(),
                        0 as *mut libc::c_void,
                        sig as *mut libc::c_void,
                    );
                }
                continue;
            }

            let mut r = self.getregs();
            if self.in_syscall {
                let mut regs = Regs {
                    nr: r.orig_rax,
                    a: [r.rdi, r.rsi, r.rdx, r.r10, r.r8, r.r9],
                    ret: 0,
                };
                match on_entry(self, &mut regs) {
                    Action::Pass => {
                        self.in_syscall = false;
                    }
                    Action::Return(v) => {
                        // Suppress: orig_rax = -1 makes the kernel skip the call
                        // (no effect); we overwrite rax with v at the exit stop.
                        r.orig_rax = u64::MAX;
                        r.rax = v;
                        self.setregs(&r);
                        self.suppress_ret = Some(v);
                        self.in_syscall = false;
                    }
                    Action::Exit(code) => return code,
                }
            } else {
                if let Some(v) = self.suppress_ret.take() {
                    r.rax = v;
                    self.setregs(&r);
                }
                self.in_syscall = true;
            }
        }
    }

    fn read_mem(&mut self, addr: u64, buf: &mut [u8]) -> usize {
        if buf.is_empty() {
            return 0;
        }
        let word = std::mem::size_of::<libc::c_long>();
        let mut n = 0usize;
        while n < buf.len() {
            // SAFETY: PTRACE_PEEKDATA returns one word of tracee memory at addr+n.
            let data = unsafe {
                libc::ptrace(
                    libc::PTRACE_PEEKDATA,
                    self.pid(),
                    (addr as usize + n) as *mut libc::c_void,
                    0 as *mut libc::c_void,
                )
            } as libc::c_long;
            let bytes = data.to_ne_bytes();
            let take = (buf.len() - n).min(word);
            buf[n..n + take].copy_from_slice(&bytes[..take]);
            n += take;
        }
        n
    }

    fn write_mem(&mut self, addr: u64, buf: &[u8]) -> usize {
        let word = std::mem::size_of::<libc::c_long>();
        let mut n = 0usize;
        while n < buf.len() {
            let take = (buf.len() - n).min(word);
            let mut bytes = [0u8; std::mem::size_of::<libc::c_long>()];
            bytes[..take].copy_from_slice(&buf[n..n + take]);
            let data = libc::c_long::from_ne_bytes(bytes);
            unsafe {
                libc::ptrace(
                    libc::PTRACE_POKEDATA,
                    self.pid(),
                    (addr as usize + n) as *mut libc::c_void,
                    data as *mut libc::c_void,
                );
            }
            n += take;
        }
        n
    }
}
