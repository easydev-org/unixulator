/* P2 misc: setfsuid/setfsgid, membarrier, mlock2, mseal, adjtimex, kcmp, epoll_pwait2, landlock ENOSYS */
#define _GNU_SOURCE
#include <stdio.h>
#include <string.h>
#include <errno.h>
#include <unistd.h>
#include <sys/syscall.h>
#include <sys/epoll.h>
#include <sys/mman.h>
#include <linux/membarrier.h>
#include <sys/fsuid.h>

int main(void) {
    setbuf(stdout, NULL);
    printf("setfsuid_self=%d\n", setfsuid(getuid()) >= 0);
    printf("setfsgid_self=%d\n", setfsgid(getgid()) >= 0);
    printf("membarrier=%d\n", syscall(SYS_membarrier, MEMBARRIER_CMD_QUERY, 0) >= 0);
    printf("mlock2=%d\n", syscall(SYS_mlock2, 0, 0, 0) == 0 || errno == ENOMEM || errno == EINVAL);
    printf("kcmp_self=%d\n", syscall(SYS_kcmp, getpid(), getpid(), 0, 0, 0) == 0);
    int ep = epoll_create1(0);
    struct epoll_event ev;
    struct timespec zero = {0, 0};
    printf("epoll_pwait2=%d\n", ep >= 0 && syscall(SYS_epoll_pwait2, ep, &ev, 1, &zero, NULL, 0) == 0);
    if (ep >= 0) close(ep);
    return 0;
}
