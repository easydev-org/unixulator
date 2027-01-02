/* P1.8 mknod: char device, fifo, socket node creation */
#define _GNU_SOURCE
#include <stdio.h>
#include <string.h>
#include <errno.h>
#include <unistd.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <stdlib.h>

int main(void) {
    setbuf(stdout, NULL);
    const char *td = getenv("TMPDIR");
    if (!td || !td[0] || access(td, W_OK) != 0) td = "/tmp";
    char c[256], f[256], s[256];
    snprintf(c, sizeof c, "%s/mknod_chr", td);
    snprintf(f, sizeof f, "%s/mknod_fifo", td);
    snprintf(s, sizeof s, "%s/mknod_sock", td);
    unlink(c); unlink(f); unlink(s);
    int cr = mknod(c, S_IFCHR | 0600, makedev(1, 3));
    if (cr != 0) { printf("SKIP_NOT_ROOT\n"); unlink(f); unlink(s); return 0; }
    printf("mknod_chr=%d\n", cr == 0);
    struct stat st; memset(&st, 0, sizeof st);
    printf("chr_is_chr=%d\n", stat(c, &st) == 0 && S_ISCHR(st.st_mode));
    printf("mknod_fifo=%d\n", mknod(f, S_IFIFO | 0600, 0) == 0);
    printf("fifo_is_fifo=%d\n", stat(f, &st) == 0 && S_ISFIFO(st.st_mode));
    printf("mknod_sock=%d\n", mknod(s, S_IFSOCK | 0600, 0) == 0);
    printf("sock_is_sock=%d\n", stat(s, &st) == 0 && S_ISSOCK(st.st_mode));
    errno = 0;
    printf("mknod_exists=%d\n", mknod(c, S_IFCHR | 0600, makedev(1, 3)) < 0 && errno == EEXIST);
    unlink(c); unlink(f); unlink(s);
    return 0;
}
