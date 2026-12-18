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

// --- stateless queries answered from a constant table (no kernel object) ---
// struct utsname: 6 fields of 65 bytes each.
struct utsname { char sysname[65], nodename[65], release[65], version[65], machine[65], domainname[65]; };
static inline void cp_str(char *d, const char *s, unsigned long max) {
    unsigned long i = 0;
    while (i + 1 < max && s[i]) { d[i] = s[i]; i++; }
    d[i] = 0;
}
static long sc3(long n, long a, long b, long c) {
    long r;
    __asm__ volatile("syscall" : "=a"(r) : "a"(n), "D"(a), "S"(b), "d"(c) : "rcx", "r11", "memory");
    return r;
}
int uname(struct utsname *u) {
    if (!u) return -14;
    if (!info_ok()) return (int)sc3(63, (long)u, 0, 0);
    cp_str(u->sysname, "Linux", 65);
    cp_str(u->nodename, "easyos", 65);
    cp_str(u->release, "6.1.0-easyos", 65);
    cp_str(u->version, "#1 SMP easyos", 65);
    cp_str(u->machine, "x86_64", 65);
    cp_str(u->domainname, "(none)", 65);
    return 0;
}
struct rlimit { unsigned long cur, max; };
// getrlimit(resource, rlim): RLIMIT_CPU 0, FSIZE 1, DATA 2, STACK 3, CORE 4,
// RSS 5, NPROC 6, NOFILE 7, MEMLOCK 8, AS 9, LOCKS 10, SIGPENDING 11,
// MSGQUEUE 12, NICE 13, RTPRIO 14, RTTIME 15.
int getrlimit(int resource, struct rlimit *rl) {
    if (!rl) return -14;
    if (!info_ok()) return (int)sc3(97, resource, (long)rl, 0);
    unsigned long v = ~0UL;
    switch (resource) {
        case 3: v = 8UL * 1024 * 1024; break;   // STACK
        case 4: v = 0; break;                    // CORE
        case 6: v = 4096; break;                 // NPROC
        case 7: v = 1024; break;                 // NOFILE
        case 10: v = 8UL * 1024 * 1024; break;   // LOCKS
        default: v = ~0UL; break;
    }
    rl->cur = v; rl->max = v;
    return 0;
}
int sched_yield(void) { return 0; }