// fastlib.c — guest-side fast path (LD_PRELOAD), Wine's "keep the server out
// of the hot path" lesson applied to linuxserver.
//
// Pure identity calls (getpid/getuid/...) need no syscall if the server
// publishes them in a read-only page the guest loads from. linuxserver maps
// EASYINFO_VA in every process and fills pid/ppid/uid/gid/euid/egid/tid/...
//
// No libc: built with -nostdlib -shared -fPIC.
typedef unsigned long u64;

#define EASYINFO_VA 0x7f0000001000UL

#define I_MAGIC   0
#define I_PID     1
#define I_PPID    2
#define I_UID     3
#define I_GID     4
#define I_EUID    5
#define I_EGID    6
#define I_TID     7
#define I_PAGESZ  8
#define I_NCPU    9

#define EASYINFO_MAGIC 0x45415359494e464fUL /* "EASYINFO" */

static inline int info_ok(void) {
    volatile u64 *p = (volatile u64 *)EASYINFO_VA;
    return p[I_MAGIC] == EASYINFO_MAGIC;
}
static inline u64 info(int i) { return ((volatile u64 *)EASYINFO_VA)[i]; }

// fallback raw syscall if the page is absent (e.g. an older server)
static inline long sc0(long n) {
    long r;
    __asm__ volatile("syscall" : "=a"(r) : "a"(n) : "rcx", "r11", "memory");
    return r;
}

int getpid(void)   { return info_ok() ? (int)info(I_PID)  : (int)sc0(39); }
int getppid(void)  { return info_ok() ? (int)info(I_PPID) : (int)sc0(110); }
int gettid(void)   { return info_ok() ? (int)info(I_TID)  : (int)sc0(186); }
unsigned int getuid(void)  { return info_ok() ? (unsigned)info(I_UID)  : (unsigned)sc0(102); }
unsigned int getgid(void)  { return info_ok() ? (unsigned)info(I_GID)  : (unsigned)sc0(104); }
unsigned int geteuid(void) { return info_ok() ? (unsigned)info(I_EUID) : (unsigned)sc0(107); }
unsigned int getegid(void) { return info_ok() ? (unsigned)info(I_EGID) : (unsigned)sc0(108); }
int getpgrp(void)  { return info_ok() ? (int)info(I_PID) : (int)sc0(111); }
int getpgid(int pid) { (void)pid; return info_ok() ? (int)info(I_PID) : (int)sc0(121); }
int sched_getcpu(void) { return 0; }
int getpagesize(void) { return info_ok() ? (int)info(I_PAGESZ) : 4096; }