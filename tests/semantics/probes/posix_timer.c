/* P0.6 POSIX timers: timer_create/settime/gettime/delete + SIGALRM delivery */
#define _GNU_SOURCE
#include <stdio.h>
#include <string.h>
#include <signal.h>
#include <time.h>
#include <unistd.h>
#include <errno.h>

static volatile sig_atomic_t got = 0;
static void h(int s) { (void)s; got++; }

int main(void) {
    setbuf(stdout, NULL);
    struct sigaction sa; memset(&sa, 0, sizeof sa);
    sa.sa_handler = h; sigemptyset(&sa.sa_mask);
    sigaction(SIGALRM, &sa, NULL);
    timer_t tid; struct sigevent sev; memset(&sev, 0, sizeof sev);
    sev.sigev_notify = SIGEV_SIGNAL; sev.sigev_signo = SIGALRM;
    printf("create=%d\n", timer_create(CLOCK_MONOTONIC, &sev, &tid) == 0);
    struct itimerspec its; memset(&its, 0, sizeof its);
    its.it_value.tv_nsec = 50 * 1000 * 1000; /* 50ms */
    printf("settime=%d\n", timer_settime(tid, 0, &its, NULL) == 0);
    struct itimerspec cur; memset(&cur, 0, sizeof cur);
    printf("gettime=%d\n", timer_gettime(tid, &cur) == 0);
    printf("remaining_positive=%d\n", cur.it_value.tv_sec > 0 || cur.it_value.tv_nsec > 0);
    usleep(150 * 1000);
    printf("signal_delivered=%d\n", got >= 1);
    printf("delete=%d\n", timer_delete(tid) == 0);
    errno = 0;
    printf("gettime_after_delete=%d\n", timer_gettime(tid, &cur) < 0 && errno == EINVAL);
    return 0;
}
