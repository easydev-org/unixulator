// bench.c — raw-syscall Linux ABI benchmark guest (static, no libc).
// Runs the same workload natively, under the base-linux ptrace supervisor,
// inside a Linux VM and under easyos + linuxserver.
//
// usage: /bin/bench <child-elf-path> <data-file-path>
//
// Output (one line per phase, ns = guest CLOCK_MONOTONIC nanoseconds):
//   BENCH syscall=<ns> write=<ns> file=<ns> forkexec=<ns> mmap=<ns> cpu=<ns> total=<ns>
#include <stdint.h>

static long sc3(long n, long a, long b, long c) {
    long r;
    __asm__ volatile("syscall" : "=a"(r) : "a"(n), "D"(a), "S"(b), "d"(c)
                     : "rcx", "r11", "memory");
    return r;
}
static long sc6(long n, long a, long b, long c, long d, long e, long f) {
    long r;
    register long r10 __asm__("r10") = d;
    register long r8 __asm__("r8") = e;
    register long r9 __asm__("r9") = f;
    __asm__ volatile("syscall" : "=a"(r) : "a"(n), "D"(a), "S"(b), "d"(c),
                     "r"(r10), "r"(r8), "r"(r9) : "rcx", "r11", "memory");
    return r;
}

static long now_ns(void) {
    long ts[2] = {0, 0};
    sc3(228 /*clock_gettime*/, 1 /*CLOCK_MONOTONIC*/, (long)ts, 0);
    return ts[0] * 1000000000L + ts[1];
}

static void wr(const char *s, long n) { sc3(1, 1, (long)s, n); }

static void put_u64(unsigned long v) {
    char b[24];
    int i = 24;
    if (v == 0) { wr("0", 1); return; }
    while (v > 0) { b[--i] = (char)('0' + (v % 10)); v /= 10; }
    wr(b + i, 24 - i);
}
static void put_sp(void) { wr(" ", 1); }
static void put_kv(const char *k, unsigned long v) {
    long n = 0; while (k[n]) n++;
    wr(k, n); wr("=", 1); put_u64(v); put_sp();
}

static unsigned long strlen_(const char *s) { unsigned long n = 0; while (s[n]) n++; return n; }

// Simple deterministic CPU workload (no syscalls): xorshift + multiply.
static unsigned long cpu_work(unsigned long iters) {
    unsigned long x = 0x9e3779b97f4a7c15UL;
    for (unsigned long i = 0; i < iters; i++) {
        x ^= x << 13; x ^= x >> 7; x ^= x << 17;
        x = x * 0x100000001b3UL + i;
    }
    return x;
}
// Touch every page of a buffer so demand paging is exercised.
static unsigned long touch_pages(char *p, unsigned long bytes) {
    unsigned long s = 0;
    for (unsigned long o = 0; o < bytes; o += 4096) { p[o] = (char)(o >> 12); s += (unsigned char)p[o]; }
    return s;
}

long *g_initial_sp;
void bench_main(void);
__attribute__((naked)) void _start(void) {
    __asm__ volatile(
        "mov %rsp, %rax\n\t"
        "mov %rax, g_initial_sp(%rip)\n\t"
        "and $-16, %rsp\n\t"
        "call bench_main\n\t");
}
void bench_main(void) {
    long *sp = g_initial_sp;
    long argc = *sp;
    char **argv = (char **)(sp + 1);
    const char *childpath = (argc > 1) ? argv[1] : "/bin/benchchild";
    const char *datapath = (argc > 2) ? argv[2] : "/bench.dat";

    // Optional in-process mode (used to measure the per-syscall user/kernel
    // cost only, without the server round-trip): "bench --probe <n>".
    if (argc > 1 && argv[1][0] == '-' && argv[1][1] == '-' && argv[1][2] == 'p') {
        long a0 = now_ns();
        long acc = 0;
        for (long i = 0; i < 2000000; i++) acc += sc3(39 /*getpid*/, 0, 0, 0);
        long a1 = now_ns();
        long a2 = now_ns();
        long tacc[2] = {0, 0};
        for (long i = 0; i < 2000000; i++) { sc3(228, 1, (long)tacc, 0); acc += tacc[0]; }
        long a3 = now_ns();
        wr("PROBE getpid_ns=", 15); put_u64((unsigned long)(a1 - a0));
        wr(" clock_ns=", 10); put_u64((unsigned long)(a3 - a2));
        wr(" acc=", 5); put_u64((unsigned long)acc);
        wr("\n", 1);
        sc3(60, 0, 0, 0);
        for (;;) {}
    }
    long total0 = now_ns();
    int fail = 0;

    // 1) trivial syscall throughput
    const long N_SYS = 100000;
    long t0 = now_ns();
    long sink = 0;
    for (long i = 0; i < N_SYS; i++) sink += sc3(39 /*getpid*/, 0, 0, 0);
    long t_sys = now_ns() - t0;
    wr("P1 ", 3); put_u64((unsigned long)t_sys); wr("\n", 1);

    // 2) write(/dev/null) throughput
    long dn = sc3(2 /*open*/, (long)"/dev/null", 1 /*O_WRONLY*/, 0);
    char wbuf[64];
    for (int i = 0; i < 64; i++) wbuf[i] = (char)i;
    long t0w = now_ns();
    const long N_WR = 50000;
    if (dn >= 0) {
        for (long i = 0; i < N_WR; i++) {
            long r = sc3(1 /*write*/, dn, (long)wbuf, 64);
            if (r != 64) { fail |= 2; break; }
        }
    } else { fail |= 2; }
    long t_wr = now_ns() - t0w;
    wr("P2 ", 3); put_u64((unsigned long)t_wr); wr("\n", 1);

    // 3) file open/read/close loop over the data file
    long t0f = now_ns();
    const long N_FILE = 1500;
    unsigned long fsum = 0;
    for (long i = 0; i < N_FILE; i++) {
        long fd = sc3(2 /*open*/, (long)datapath, 0, 0);
        if (fd < 0) { fail |= 4; break; }
        char buf[512];
        long n = sc3(0 /*read*/, fd, (long)buf, 512);
        if (n < 0) { fail |= 4; }
        else { for (long k = 0; k < n; k++) fsum += (unsigned char)buf[k]; }
        sc3(3 /*close*/, fd, 0, 0);
    }
    long t_file = now_ns() - t0f;
    wr("P3 ", 3); put_u64((unsigned long)t_file); wr("\n", 1);

    // 4) fork + execve(child) + wait4 loop
    long t0x = now_ns();
    const long N_FE = 30;
    long fe_ok = 0;
    for (long i = 0; i < N_FE; i++) {
        long pid = sc3(57 /*fork*/, 0, 0, 0);
        if (pid == 0) {
            char *av[2];
            av[0] = (char *)childpath;
            av[1] = 0;
            sc3(59 /*execve*/, (long)childpath, (long)av, 0);
            sc3(60 /*exit*/, 127, 0, 0);
            for (;;) {}
        } else if (pid > 0) {
            int st = 0;
            long r = sc6(61 /*wait4*/, pid, (long)&st, 0, 0, 0, 0);
            if (r == pid && st == 0) fe_ok++;
        } else { fail |= 8; break; }
    }
    long t_fe = now_ns() - t0x;
    wr("P4 ", 3); put_u64((unsigned long)t_fe); wr("\n", 1);
    if (fe_ok != N_FE) fail |= 8;

    // 5) mmap + touch every page + munmap
    long t0m = now_ns();
    const long N_MM = 8;
    const unsigned long MM_LEN = 2UL * 1024 * 1024;
    unsigned long msum = 0;
    for (long i = 0; i < N_MM; i++) {
        long p = sc6(9 /*mmap*/, 0, (long)MM_LEN, 3 /*RW*/, 0x22 /*PRIVATE|ANON*/, -1, 0);
        if (p < 0) { fail |= 16; break; }
        msum += touch_pages((char *)p, MM_LEN);
        sc3(11 /*munmap*/, p, (long)MM_LEN, 0);
    }
    long t_mm = now_ns() - t0m;
    wr("P5 ", 3); put_u64((unsigned long)t_mm); wr("\n", 1);

    // 6) pure CPU work (no syscalls)
    long t0c = now_ns();
    unsigned long csum = cpu_work(100000000UL);
    long t_cpu = now_ns() - t0c;
    wr("P6 ", 3); put_u64((unsigned long)t_cpu); wr("\n", 1);

    long total = now_ns() - total0;

    {
        // dump errno/failure detail
        wr("DETAIL fail=", 11); put_u64((unsigned long)fail);
        wr(" dn_ok=", 7); put_u64((unsigned long)(dn >= 0));
        wr(" fe_ok=", 7); put_u64((unsigned long)fe_ok);
        wr("\n", 1);
    }
    wr("BENCH ", 6);
    put_kv("syscall", (unsigned long)t_sys);
    put_kv("write", (unsigned long)t_wr);
    put_kv("file", (unsigned long)t_file);
    put_kv("forkexec", (unsigned long)t_fe);
    put_kv("mmap", (unsigned long)t_mm);
    put_kv("cpu", (unsigned long)t_cpu);
    put_kv("total", (unsigned long)total);
    put_kv("fail", (unsigned long)fail);
    put_kv("chk", (unsigned long)(sink ^ (long)fsum ^ (long)msum ^ (long)csum ^ (long)fe_ok));
    wr("\n", 1);
    sc3(60 /*exit*/, 0, 0, 0);
    for (;;) {}
}
