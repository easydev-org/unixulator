/* guest.c — a tiny raw Linux x86_64 program (no libc, no PT_INTERP).
 * Issues real Linux syscalls via `syscall`: write(1), mmap(9), exit(60),
 * and touches an unmapped page to exercise the server's pager. */
static long sc3(long n, long a, long b, long c) {
    long r;
    __asm__ volatile("syscall" : "=a"(r) : "a"(n), "D"(a), "S"(b), "d"(c) : "rcx", "r11", "memory");
    return r;
}
static long sc6(long n, long a, long b, long c, long d, long e, long f) {
    long r;
    register long r10 __asm__("r10") = d;
    register long r8 __asm__("r8") = e;
    register long r9 __asm__("r9") = f;
    __asm__ volatile("syscall" : "=a"(r) : "a"(n), "D"(a), "S"(b), "d"(c), "r"(r10), "r"(r8), "r"(r9) : "rcx", "r11", "memory");
    return r;
}
static void wr(const char *s, long n) { sc3(1, 1, (long)s, n); }

void _start(void) {
    wr("HELLO-FROM-LINUX-GUEST\n", 23);
    /* mmap(0x7000000000, 0x2000, RW, MAP_PRIVATE|MAP_ANON|MAP_FIXED, -1, 0) */
    long p = sc6(9, 0x9000000000L, 0x2000, 3, 0x32, -1, 0);
    if (p == 0x9000000000L) {
        *(volatile char *)p = 'A';
        *(volatile char *)(p + 0x1000) = 'B';
        wr("MMAP-OK\n", 8);
    } else {
        wr("MMAP-FAIL\n", 10);
    }
    /* Touch a page that was never mmap'd: the server's pager must back it. */
    volatile char *q = (volatile char *)0x9100000000L;
    *q = 'P';
    if (*q == 'P') wr("PAGER-OK\n", 9);
    wr("BYE-FROM-LINUX-GUEST\n", 21);
    sc3(60, 0, 0, 0);
    for (;;) {}
}
