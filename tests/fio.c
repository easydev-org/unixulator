/* fio.c - exercises the translated file syscalls end to end, UNMODIFIED:
 *   openat / read / write / lseek / close, plus a missing-file error path.
 * See tests/run.sh. */
#include <fcntl.h>
#include <unistd.h>
#include <string.h>

static long w(const char *s) { return write(1, s, strlen(s)); }

int main(void) {
    char buf[64];

    /* 1) read /etc/hostname via openat/read/close */
    int fd = openat(AT_FDCWD, "/etc/hostname", O_RDONLY);
    if (fd < 0) { w("open fail\n"); return 1; }
    long n = read(fd, buf, sizeof buf);
    if (n > 0) { w("[1] "); (void)write(1, buf, (unsigned long)n); }
    close(fd);

    /* 2) write a file, seek back, read it - full round trip through translation */
    int out = openat(AT_FDCWD, "/tmp/lu_foobar.txt", O_RDWR | O_CREAT | O_TRUNC, 0644);
    if (out < 0) { w("wopen fail\n"); return 2; }
    const char *msg = "roundtrip-data";
    (void)write(out, msg, strlen(msg));
    lseek(out, 0, SEEK_SET);
    char rbuf[64];
    long rn = read(out, rbuf, sizeof rbuf);
    w("[2] ");
    if (rn > 0) (void)write(1, rbuf, (unsigned long)rn);
    w("\n");
    close(out);

    /* 3) a missing file must come back as -ENOENT */
    int m = openat(AT_FDCWD, "/nonexistent_xyz", O_RDONLY);
    w(m < 0 ? "[3] ENOENT ok\n" : "[3] unexpected open\n");

    return 0;
}
