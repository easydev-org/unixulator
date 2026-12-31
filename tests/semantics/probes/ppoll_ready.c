/* ppoll/poll readiness must be exact: an idle pipe read-end is NOT ready, a
 * written pipe is; a woken ppoll with no ready fd times out with 0.
 * (GLib's GSource starvation in gnome/cinnamon traced back to poll readiness
 * being wrong in the guest; this is the oracle contract.) */
#define _GNU_SOURCE
#include <stdio.h>
#include <poll.h>
#include <unistd.h>
#include <time.h>
#include <errno.h>

int main(void) {
    int p[2]; int r = pipe(p);
    printf("pipe=%d\n", r);
    struct pollfd fds[1] = {{ .fd = p[0], .events = POLLIN }};
    struct timespec ts = {0, 70 * 1000 * 1000};
    int n = ppoll(fds, 1, &ts, NULL);
    printf("idle_timeout=%d revents=%d\n", n, fds[0].revents);
    write(p[1], "x", 1);
    fds[0].revents = 0;
    ts.tv_nsec = 200 * 1000 * 1000;
    n = ppoll(fds, 1, &ts, NULL);
    printf("readable=%d revents=%d\n", n, fds[0].revents);
    char c; if (read(p[0], &c, 1) != 1) c = 0;
    printf("read_char=%c\n", c);
    fds[0].revents = 0;
    ts.tv_nsec = 30 * 1000 * 1000;
    n = ppoll(fds, 1, &ts, NULL);
    printf("after_read_idle=%d revents=%d\n", n, fds[0].revents);
    close(p[0]); close(p[1]);
    /* HUP on closed write end */
    pipe(p); close(p[1]);
    fds[0].fd = p[0]; fds[0].events = POLLIN; fds[0].revents = 0;
    ts.tv_nsec = 50 * 1000 * 1000;
    n = ppoll(fds, 1, &ts, NULL);
    printf("hup_ready=%d hup_bit=%d\n", n == 1, (fds[0].revents & POLLHUP) != 0);
    close(p[0]);
    return 0;
}
