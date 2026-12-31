/* syscall 213 epoll_create still exists and must behave like a normal epoll
 * instance (enlightenment's efreet/battery hit a missing 213 before). */
#include <stdio.h>
#include <unistd.h>
#include <sys/syscall.h>
#include <sys/epoll.h>
#include <errno.h>

int main(void) {
    int fd = (int)syscall(SYS_epoll_create, 1);
    printf("epoll_create213 fd>=0=%d\n", fd >= 0);
    if (fd < 0) { printf("errno=%d\n", errno); return 1; }
    int r = epoll_ctl(fd, EPOLL_CTL_ADD, 0, &(struct epoll_event){.events = EPOLLIN});
    printf("epoll_ctl_add_stdin=%d\n", r);
    close(fd);
    return 0;
}
