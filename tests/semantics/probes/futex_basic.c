/* futex wait/wake oracle (private futex). */
#define _GNU_SOURCE
#include <stdio.h>
#include <linux/futex.h>
#include <sys/syscall.h>
#include <unistd.h>
#include <errno.h>
#include <pthread.h>

static int fut = 0;
static int woke = 0;
static void *waiter(void *arg) {
    (void)arg;
    int v = fut;
    long r = syscall(SYS_futex, &fut, FUTEX_WAIT_PRIVATE, v, NULL, NULL, 0);
    woke = (r == 0);
    return NULL;
}
int main(void) {
    /* value mismatch => EAGAIN immediately */
    fut = 7;
    long r = syscall(SYS_futex, &fut, FUTEX_WAIT_PRIVATE, 999, NULL, NULL, 0);
    printf("mismatch_EAGAIN=%d errno=%d\n", r == -1 && errno == EAGAIN, errno);
    pthread_t t; pthread_create(&t, NULL, waiter, NULL);
    usleep(60 * 1000);
    fut = 1;
    int n = (int)syscall(SYS_futex, &fut, FUTEX_WAKE_PRIVATE, 1, NULL, NULL, 0);
    pthread_join(t, NULL);
    printf("wake_n=%d woke=%d\n", n, woke);
    return 0;
}
