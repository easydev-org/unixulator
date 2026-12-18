// real_runner.c — static Linux guest that runs one real workload and reports
// wall-clock milliseconds. Works on all four arms:
//   native / base-linux / easyos : argv[1] = shell command
//   QEMU/KVM Linux VM (PID 1)    : command read from /cmd (initramfs file)
#include <stdint.h>

static long sc6(long n, long a, long b, long c, long d, long e, long f) {
    long r;
    register long r10 __asm__("r10") = d;
    register long r8 __asm__("r8") = e;
    register long r9 __asm__("r9") = f;
    __asm__ volatile("syscall" : "=a"(r) : "a"(n), "D"(a), "S"(b), "d"(c),
                     "r"(r10), "r"(r8), "r"(r9) : "rcx", "r11", "memory");
    return r;
}
static long sc3(long n, long a, long b, long c) { return sc6(n, a, b, c, 0, 0, 0); }

static void wr(const char *s, long n) { sc3(1, 1, (long)s, n); }
static long slen(const char *s) { long n = 0; while (s[n]) n++; return n; }
static void put_u64(unsigned long v) {
    char b[24]; int i = 24;
    if (v == 0) { wr("0", 1); return; }
    while (v > 0) { b[--i] = (char)('0' + (v % 10)); v /= 10; }
    wr(b + i, 24 - i);
}
static long now_ns(void) {
    long ts[2] = {0, 0};
    sc3(228, 1, (long)ts, 0);
    return ts[0] * 1000000000L + ts[1];
}

static char cmdbuf[512];

// Minimal mount(2) via syscall 165.
static void mount_p(const char *src, const char *tgt, const char *fst) {
    sc6(165, (long)src, (long)tgt, (long)fst, 0, 0, 0);
}

long *g_sp;
void runner_main(void);
__attribute__((naked)) void _start(void) {
    __asm__ volatile(
        "mov %rsp, %rax\n\t"
        "mov %rax, g_sp(%rip)\n\t"
        "and $-16, %rsp\n\t"
        "call runner_main\n\t");
}
void runner_main(void) {
    long *sp = g_sp;
    long argc = *sp;
    char **argv = (char **)(sp + 1);
    const char *cmd = 0;

    // PID 1 (Linux VM initramfs): mount and read /cmd. Also do this when
    // invoked from an initramfs in the Linux VM where argv[1] is the path of
    // this binary ("/init") rather than the workload command.
    if (sc3(39, 0, 0, 0) == 1 || (argc > 1 && argv[1] && argv[1][0] == '/' && argv[1][1] == 'i' && argv[1][2] == 'n' && argv[1][3] == 'i' && argv[1][4] == 't' && argv[1][5] == 0)) {
        mount_p("proc", "/proc", "proc");
        mount_p("sysfs", "/sys", "sysfs");
        mount_p("devtmpfs", "/dev", "devtmpfs");
        long fd = sc3(2, (long)"/cmd", 0, 0);
        if (fd >= 0) {
            long n = 0;
            while (n < (long)sizeof(cmdbuf) - 1) {
                long r = sc3(0, fd, (long)(cmdbuf + n), 1);
                if (r <= 0) break;
                if (cmdbuf[n] == '\n') break;
                n++;
            }
            cmdbuf[n] = 0;
            cmd = cmdbuf;
            sc3(3, fd, 0, 0);
        }
    }
    if (!cmd && argc > 1) cmd = argv[1];
    if (!cmd) cmd = "echo no-cmd";

    long t0 = now_ns();
    long pid = sc3(57, 0, 0, 0);
    if (pid == 0) {
        char *av[4];
        av[0] = (char *)"/bin/dash";
        av[1] = (char *)"-c";
        av[2] = (char *)cmd;
        av[3] = 0;
        char *ep[4];
        ep[0] = (char *)"PATH=/tmp/realbin:/bin:/usr/bin";
        ep[1] = (char *)"HOME=/root";
        ep[2] = (char *)"LD_LIBRARY_PATH=/lib/x86_64-linux-gnu:/usr/lib/x86_64-linux-gnu";
        ep[3] = 0;
        sc3(59, (long)"/bin/dash", (long)av, (long)ep);
        wr("RUNNER-EXEC-FAIL\n", 17);
        sc3(60, 127, 0, 0);
        for (;;) {}
    }
    int st = 0;
    sc6(61, pid, (long)&st, 0, 0, 0, 0);
    long t1 = now_ns();

    wr("REAL ", 5);
    wr(cmd, slen(cmd) > 40 ? 40 : slen(cmd));
    wr(" ms=", 4);
    put_u64((unsigned long)((t1 - t0) / 1000000));
    wr(" status=", 8);
    put_u64((unsigned long)(st & 0xffff));
    wr("\n", 1);
    sc3(60, 0, 0, 0);
    for (;;) {}
}
