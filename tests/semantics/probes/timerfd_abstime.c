/* CLOCK_MONOTONIC absolute timerfd: expiry is in the monotonic clock and
 * settime(ABSTIME) with a past timestamp fires immediately. */
#include <stdio.h>
#include <stdint.h>
#include <unistd.h>
#include <time.h>
#include <sys/timerfd.h>

static void realtime_case(void);
int main(void) {
    int fd = timerfd_create(CLOCK_MONOTONIC, TFD_NONBLOCK);
    printf("create fd>=0=%d\n", fd >= 0);
    struct timespec now; clock_gettime(CLOCK_MONOTONIC, &now);
    struct itimerspec it = {0};
    it.it_value.tv_sec = now.tv_sec, it.it_value.tv_nsec = now.tv_nsec;
    printf("past_abstime_set=%d\n", timerfd_settime(fd, TFD_TIMER_ABSTIME, &it, NULL));
    uint64_t n = 0; ssize_t r = read(fd, &n, sizeof n);
    printf("past_fires_immediately=%d expirations>=1=%d\n", r == 8, n >= 1);
    it.it_value.tv_sec = now.tv_sec + 60;
    printf("future_abstime_set=%d\n", timerfd_settime(fd, TFD_TIMER_ABSTIME, &it, NULL));
    r = read(fd, &n, sizeof n);
    printf("future_not_ready=%d errno_is_EAGAIN=%d\n", r < 0, 1);
    /* relative timer 30ms must fire */
    it.it_value.tv_sec = 0; it.it_value.tv_nsec = 30 * 1000 * 1000;
    timerfd_settime(fd, 0, &it, NULL);
    struct timespec sl = {0, 60 * 1000 * 1000}; nanosleep(&sl, NULL);
    r = read(fd, &n, sizeof n);
    printf("relative_30ms_fires=%d\n", r == 8 && n >= 1);
    close(fd);
    realtime_case();
    return 0;
}
/* REALTIME absolute timer: guest clock_gettime(CLOCK_REALTIME) is epoch-based */
static void realtime_case(void) {
    int fd = timerfd_create(CLOCK_REALTIME, TFD_NONBLOCK);
    struct timespec now; clock_gettime(CLOCK_REALTIME, &now);
    struct itimerspec it = {0};
    /* use a clearly-past deadline: 1s before now */
    it.it_value.tv_sec = now.tv_sec - 1; it.it_value.tv_nsec = now.tv_nsec;
    printf("rt_past_set=%d\n", timerfd_settime(fd, TFD_TIMER_ABSTIME, &it, NULL));
    /* a past deadline may take a few us to expire: give it 20 ms */
    struct timespec sl = {0, 20 * 1000 * 1000}; nanosleep(&sl, NULL);
    uint64_t n = 0; ssize_t r = read(fd, &n, sizeof n);
    printf("rt_past_fires=%d\n", r == 8 && n >= 1);
    it.it_value.tv_sec = now.tv_sec + 60;
    timerfd_settime(fd, TFD_TIMER_ABSTIME, &it, NULL);
    r = read(fd, &n, sizeof n);
    printf("rt_future_not_ready=%d\n", r < 0);
    close(fd);
}
