/* P1.1 mount table: bind mount, visibility via mountpoint, umount, unshare(CLONE_NEWNS) isolation */
#define _GNU_SOURCE
#include <stdio.h>
#include <string.h>
#include <errno.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <sched.h>
#include <stdlib.h>

int main(void) {
    setbuf(stdout, NULL);
    const char *td = getenv("TMPDIR");
    if (!td || !td[0] || access(td, W_OK) != 0) td = "/tmp";
    char base[256], src[300], dst[300], f1[320], f2[320];
    snprintf(base, sizeof base, "%s/mnttest", td);
    snprintf(src, sizeof src, "%s/src", base); snprintf(dst, sizeof dst, "%s/dst", base);
    snprintf(f1, sizeof f1, "%s/src/file.txt", base); snprintf(f2, sizeof f2, "%s/dst/file.txt", base);
    mkdir(base, 0755); mkdir(src, 0755); mkdir(dst, 0755);
    int fd = open(f1, O_CREAT | O_WRONLY | O_TRUNC, 0644);
    write(fd, "bind-content", 12); close(fd);
    printf("before_open=%d\n", open(f2, O_RDONLY) < 0);
    int br = mount(src, dst, NULL, MS_BIND, NULL);
    if (br != 0) { printf("SKIP_NOT_ROOT\n"); unlink(f1); rmdir(src); rmdir(dst); rmdir(base); return 0; }
    printf("bind=%d\n", br == 0);
    fd = open(f2, O_RDONLY);
    char b[32]; memset(b, 0, sizeof b);
    ssize_t n = fd >= 0 ? read(fd, b, sizeof b - 1) : -1;
    if (fd >= 0) close(fd);
    printf("after_open=%d data=%s\n", n > 0, n > 0 ? b : "");
    /* child with a private mount namespace: unshare(CLONE_NEWNS) then umount */
    pid_t p = fork();
    if (p == 0) {
        int r = unshare(CLONE_NEWNS);
        int u = umount(dst);
        int gone = open(f2, O_RDONLY) < 0;
        printf("child_unshare=%d umount=%d gone=%d\n", r == 0, u == 0, gone);
        fflush(stdout);
        _exit(0);
    }
    waitpid(p, NULL, 0);
    /* parent still sees the bind mount */
    fd = open(f2, O_RDONLY);
    printf("parent_still_mounted=%d\n", fd >= 0);
    if (fd >= 0) close(fd);
    int ur = umount(dst);
    printf("umount=%d\n", ur == 0);
    printf("after_umount_open=%d\n", open(f2, O_RDONLY) < 0);
    fflush(stdout);
    unlink(f1); rmdir(src); rmdir(dst); rmdir(base);
    return 0;
}
