/* epoll LT/ET + EPOLLHUP + close semantics oracle. */
#define _GNU_SOURCE
#include <stdio.h>
#include <sys/epoll.h>
#include <unistd.h>
#include <errno.h>

int main(void) {
    int fd = epoll_create1(0);
    int p[2]; pipe(p);
    struct epoll_event ev = { .events = EPOLLIN, .data.u64 = 0x1234 };
    printf("add=%d\n", epoll_ctl(fd, EPOLL_CTL_ADD, p[0], &ev));
    struct epoll_event out[4];
    int n = epoll_wait(fd, out, 4, 0);
    printf("idle_wait=%d\n", n);
    write(p[1], "abc", 3);
    n = epoll_wait(fd, out, 4, 0);
    printf("lt_wait=%d data=%llx\n", n, (unsigned long long)out[0].data.u64);
    char b[3]; if (read(p[0], b, 3) != 3) b[0] = 0;
    n = epoll_wait(fd, out, 4, 0);
    printf("after_drain=%d\n", n);
    write(p[1], "z", 1);
    ev.events = EPOLLIN | EPOLLET; ev.data.u64 = 0x99;
    epoll_ctl(fd, EPOLL_CTL_MOD, p[0], &ev);
    n = epoll_wait(fd, out, 4, 0);
    printf("et_first=%d\n", n);
    n = epoll_wait(fd, out, 4, 0);
    printf("et_second_no_rearm=%d\n", n);
    close(p[1]);
    n = epoll_wait(fd, out, 4, 50);
    printf("hup_after_close_write=%d revents_hup=%d\n", n, n > 0 && (out[0].events & EPOLLHUP) != 0);
    close(p[0]); close(fd);
    printf("ebadf=%d\n", epoll_wait(fd, out, 4, 0));
    return 0;
}
