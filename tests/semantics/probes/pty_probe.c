/* P0.10 PTY: posix_openpt/grantpt/unlockpt/ptsname, master<->slave data, winsize/termios ioctls */
#define _GNU_SOURCE
#include <stdio.h>
#include <string.h>
#include <errno.h>
#include <unistd.h>
#include <fcntl.h>
#include <stdlib.h>
#include <termios.h>
#include <sys/ioctl.h>

int main(void) {
    setbuf(stdout, NULL);
    int m = posix_openpt(O_RDWR | O_NOCTTY);
    printf("openpt=%d\n", m >= 0);
    printf("grantpt=%d\n", grantpt(m) == 0);
    printf("unlockpt=%d\n", unlockpt(m) == 0);
    char *pn = ptsname(m);
    printf("ptsname=%d\n", pn != NULL && strncmp(pn, "/dev/pts/", 9) == 0);
    int s = open(pn, O_RDWR | O_NOCTTY);
    printf("open_slave=%d\n", s >= 0);
    /* master -> slave (canonical mode needs a newline; raw mode makes reads
     * return immediately, so set raw on both ends after opening the slave) */
    struct termios t0; tcgetattr(s, &t0); cfmakeraw(&t0); tcsetattr(s, TCSANOW, &t0);
    write(m, "from-master", 11);
    char buf[64]; memset(buf, 0, sizeof buf);
    ssize_t n = read(s, buf, sizeof buf);
    printf("m2s=%zd data=%s\n", n, n > 0 ? buf : "");
    /* slave -> master */
    write(s, "from-slave", 10);
    memset(buf, 0, sizeof buf);
    n = read(m, buf, sizeof buf);
    printf("s2m=%zd data=%s\n", n, n > 0 ? buf : "");
    /* winsize */
    struct winsize ws = { .ws_row = 40, .ws_col = 120 };
    int r1 = ioctl(s, TIOCSWINSZ, &ws);
    printf("set_winsz=%d\n", r1 == 0);
    struct winsize ws2; memset(&ws2, 0, sizeof ws2);
    int r2 = ioctl(s, TIOCGWINSZ, &ws2);
    printf("get_winsz=%d rows=%d cols=%d\n", r2 == 0, ws2.ws_row, ws2.ws_col);
    /* termios */
    struct termios t; memset(&t, 0, sizeof t);
    printf("tcget=%d\n", tcgetattr(m, &t) == 0);
    printf("isatty=%d\n", isatty(s) == 1);
    close(s); close(m);
    return 0;
}
