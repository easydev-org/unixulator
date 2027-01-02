/* P0.7 waitid: WEXITED with siginfo_t (si_pid/si_status), WNOHANG, ECHILD */
#define _GNU_SOURCE
#include <stdio.h>
#include <string.h>
#include <errno.h>
#include <unistd.h>
#include <sys/wait.h>
#include <stdlib.h>

int main(void) {
    setbuf(stdout, NULL);
    /* WNOHANG with no children -> ECHILD */
    siginfo_t si; memset(&si, 0, sizeof si);
    errno = 0;
    int r = waitid(P_ALL, 0, &si, WEXITED | WNOHANG);
    printf("nochild=%d errno=%d\n", r < 0 && errno == ECHILD, errno);
    pid_t p = fork();
    if (p == 0) { _exit(7); }
    /* waitid WEXITED blocking */
    memset(&si, 0, sizeof si);
    r = waitid(P_PID, (id_t)p, &si, WEXITED);
    printf("waitid=%d\n", r == 0);
    printf("si_signo=%d\n", si.si_signo);
    printf("si_code=%d\n", si.si_code);
    printf("si_pid_match=%d\n", si.si_pid == p);
    printf("si_status=%d\n", si.si_status);
    return 0;
}
