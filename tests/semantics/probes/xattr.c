/* P0.3 xattr: set/get/list/remove on user.* + ENODATA/ERANGE */
#define _GNU_SOURCE
#include <stdio.h>
#include <string.h>
#include <errno.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/xattr.h>
#include <sys/stat.h>
#include <stdlib.h>

int main(void) {
    setbuf(stdout, NULL);
    const char *td = getenv("TMPDIR");
    if (!td || !td[0] || access(td, W_OK) != 0) td = "/tmp";
    char p[256];
    snprintf(p, sizeof p, "%s/xattrprobe.dat", td);
    unlink(p);
    int fd = open(p, O_CREAT | O_RDWR | O_TRUNC, 0644);
    printf("setxattr=%d\n", setxattr(p, "user.test", "hello", 5, 0) == 0);
    char buf[64]; memset(buf, 0, sizeof buf);
    ssize_t n = getxattr(p, "user.test", buf, sizeof buf);
    printf("getxattr=%zd val=%s\n", n, n > 0 ? buf : "");
    printf("getxattr_small_ERANGE=%d\n", getxattr(p, "user.test", buf, 2) < 0 && errno == ERANGE);
    printf("getxattr_missing_ENODATA=%d\n", getxattr(p, "user.nope", buf, sizeof buf) < 0 && errno == ENODATA);
    printf("listxattr=%d\n", listxattr(p, buf, sizeof buf) >= 9 && memmem(buf, (size_t)listxattr(p, buf, sizeof buf), "user.test", 9) != NULL);
    printf("setxattr_second=%d\n", setxattr(p, "user.other", "v2", 2, 0) == 0);
    printf("removexattr=%d\n", removexattr(p, "user.test") == 0);
    printf("removexattr_missing_ENODATA=%d\n", removexattr(p, "user.test") < 0 && errno == ENODATA);
    printf("fsetxattr=%d\n", fsetxattr(fd, "user.fd", "x", 1, 0) == 0);
    close(fd);
    unlink(p);
    return 0;
}
