/* P2 device nodes: /dev/kmsg, /dev/rtc -> ENODEV, /dev/fuse -> ENODEV, /dev/net/tun -> ENODEV,
 * AF_INET6 socket -> EAFNOSUPPORT, binfmt_misc status */
#define _GNU_SOURCE
#include <stdio.h>
#include <string.h>
#include <errno.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/socket.h>

static int open_errno(const char *p) { errno = 0; int fd = open(p, O_RDONLY); int e = errno; if (fd >= 0) close(fd); return fd >= 0 ? 0 : e; }

int main(void) {
    setbuf(stdout, NULL);
    int k = open("/dev/kmsg", O_RDONLY);
    printf("kmsg_open=%d\n", k >= 0);
    if (k >= 0) { char b[16]; ssize_t n = read(k, b, sizeof b); printf("kmsg_read_eof=%d\n", n == 0); close(k); }
    printf("rtc_ENODEV=%d\n", open_errno("/dev/rtc") == ENODEV);
    printf("fuse_ENODEV=%d\n", open_errno("/dev/fuse") == ENODEV);
    printf("tun_ENODEV=%d\n", open_errno("/dev/net/tun") == ENODEV);
    errno = 0;
    int s6 = socket(AF_INET6, SOCK_STREAM, 0);
    printf("inet6_EAFNOSUPPORT=%d\n", s6 < 0 && errno == EAFNOSUPPORT);
    int f = open("/proc/sys/fs/binfmt_misc/status", O_RDONLY);
    char b[32] = {0};
    if (f >= 0) { read(f, b, sizeof b - 1); close(f); }
    printf("binfmt_status=%d val=%s", f >= 0, b);
    if (b[0] && b[strlen(b)-1] != '\n') printf("\n");
    return 0;
}
