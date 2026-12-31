/* Guest libc ABI layout oracle: these sizeof/offsetof values are the kernel
 * UAPI contract that linuxserver's syscall layer must agree with. */
#define _GNU_SOURCE
#include <stdio.h>
#include <stddef.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/uio.h>
#include <sys/epoll.h>
#include <sys/timerfd.h>
#include <sys/signalfd.h>
#include <sys/socket.h>
#include <sys/utsname.h>
#include <signal.h>
#include <termios.h>
#include <linux/futex.h>
#include <poll.h>
#include <time.h>
#include <sys/shm.h>

int main(void) {
    printf("stat size=%zu off_st_mode=%zu off_st_size=%zu off_st_mtim=%zu\n",
           sizeof(struct stat), offsetof(struct stat, st_mode),
           offsetof(struct stat, st_size), offsetof(struct stat, st_mtim));
    printf("statx size=%zu\n", sizeof(struct statx));
    printf("iovec %zu %zu\n", sizeof(struct iovec), offsetof(struct iovec, iov_base));
    printf("epoll_event %zu %zu\n", sizeof(struct epoll_event), offsetof(struct epoll_event, data));
    printf("itimerspec %zu %zu\n", sizeof(struct itimerspec), offsetof(struct itimerspec, it_value));
    printf("signalfd_siginfo %zu\n", sizeof(struct signalfd_siginfo));
    printf("msghdr %zu %zu %zu\n", sizeof(struct msghdr), offsetof(struct msghdr, msg_iov),
           offsetof(struct msghdr, msg_control));
    printf("cmsghdr %zu\n", sizeof(struct cmsghdr));
    printf("utsname %zu\n", sizeof(struct utsname));
    printf("sigaction %zu %zu\n", sizeof(struct sigaction), offsetof(struct sigaction, sa_flags));
    printf("sigset_t %zu\n", sizeof(sigset_t));
    printf("termios %zu\n", sizeof(struct termios));
    printf("pollfd %zu\n", sizeof(struct pollfd));
    printf("timespec %zu\n", sizeof(struct timespec));
    printf("futex_wait_op=%d requeue_op=%d wake_op=%d\n",
           (int)FUTEX_WAIT, (int)FUTEX_REQUEUE, (int)FUTEX_WAKE);
    printf("tfd_abstime=%d tfd_nonblock=%d\n", (int)TFD_TIMER_ABSTIME, (int)TFD_NONBLOCK);
    printf("shm constants: %d %d\n", (int)SHM_RDONLY, (int)SHM_RND);
    return 0;
}
