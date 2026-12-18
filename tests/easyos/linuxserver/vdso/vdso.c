// vDSO for linuxserver guests: clock_gettime / gettimeofday / time / clock_getres /
// getcpu reading the easyos kernel clock page (mapped read-only at CLOCK_VA in
// every VSpace). Compiled by build.rs with -shared + version script LINUX_2.6.
typedef unsigned long u64;
typedef long i64;
typedef unsigned int u32;

#define CLOCK_VA 0x8020000000UL
#define EPOCH 1704067200UL
#define CLOCK_REALTIME 0
#define CLOCK_MONOTONIC 1
#define CLOCK_MONOTONIC_RAW 4
#define CLOCK_MONOTONIC_COARSE 6
#define CLOCK_REALTIME_COARSE 7

struct timespec { i64 tv_sec; i64 tv_nsec; };
struct timeval { i64 tv_sec; i64 tv_usec; };
struct timezone { int tz_minuteswest; int tz_dsttime; };

static inline u64 rdtsc(void) {
    u32 lo, hi;
    __asm__ volatile("rdtsc" : "=a"(lo), "=d"(hi));
    return ((u64)hi << 32) | lo;
}

static inline u64 clock_page_ns(void) {
    volatile u64 *cp = (volatile u64 *)CLOCK_VA;
    u64 ns = cp[7];
    u64 ctr = cp[5];
    u64 hz = cp[6];
    if (hz == 0) return ns;
    u64 now = rdtsc();
    if (now < ctr) return ns;
    u64 d = now - ctr;
    // Keep d*1e9 in 64 bits (delta is sub-tick; clamp just in case).
    if (d > 18000000000ULL) d = 18000000000ULL;
    return ns + (d * 1000000000ULL) / hz;
}

int __vdso_clock_gettime(int clk_id, struct timespec *ts) {
    if (!ts) return -14;
    int realtime;
    if (clk_id == CLOCK_REALTIME || clk_id == CLOCK_REALTIME_COARSE) realtime = 1;
    else if (clk_id == CLOCK_MONOTONIC || clk_id == CLOCK_MONOTONIC_RAW || clk_id == CLOCK_MONOTONIC_COARSE) realtime = 0;
    else return -22;
    u64 ns = clock_page_ns();
    u64 sec = ns / 1000000000ULL;
    ts->tv_nsec = (i64)(ns - sec * 1000000000ULL);
    ts->tv_sec = (i64)(realtime ? sec + EPOCH : sec);
    return 0;
}

int __vdso_gettimeofday(struct timeval *tv, struct timezone *tz) {
    if (tv) {
        u64 ns = clock_page_ns();
        u64 sec = ns / 1000000000ULL;
        tv->tv_sec = (i64)(sec + EPOCH);
        tv->tv_usec = (i64)((ns - sec * 1000000000ULL) / 1000);
    }
    if (tz) { tz->tz_minuteswest = 0; tz->tz_dsttime = 0; }
    return 0;
}

i64 __vdso_time(i64 *t) {
    u64 ns = clock_page_ns();
    i64 sec = (i64)(ns / 1000000000ULL + EPOCH);
    if (t) *t = sec;
    return sec;
}

int __vdso_clock_getres(int clk_id, struct timespec *res) {
    if (clk_id != CLOCK_REALTIME && clk_id != CLOCK_MONOTONIC &&
        clk_id != CLOCK_MONOTONIC_RAW && clk_id != CLOCK_REALTIME_COARSE &&
        clk_id != CLOCK_MONOTONIC_COARSE) return -22;
    if (res) { res->tv_sec = 0; res->tv_nsec = 1; }
    return 0;
}

int __vdso_getcpu(unsigned *cpu, unsigned *node, void *tcache) {
    (void)tcache;
    if (cpu) *cpu = 0;
    if (node) *node = 0;
    return 0;
}
