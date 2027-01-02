/* P1.9 /proc container view: in a new pid ns the child is pid 1 and /proc/self/status shows Pid 1 */
#define _GNU_SOURCE
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <sched.h>
#include <sys/wait.h>
#include <stdlib.h>

static int status_pid(void) {
    FILE *f = fopen("/proc/self/status", "r"); if (!f) return -1;
    char line[256]; int pid = -1;
    while (fgets(line, sizeof line, f)) { if (strncmp(line, "Pid:", 4) == 0) { pid = atoi(line + 4); break; } }
    fclose(f); return pid;
}

int main(void) {
    setbuf(stdout, NULL);
    printf("root_status_pid_positive=%d\n", status_pid() > 0);
    unshare(CLONE_NEWPID);
    pid_t p = fork();
    if (p == 0) {
        printf("child_getpid_1=%d\n", getpid() == 1);
        printf("child_status_pid_1=%d\n", status_pid() == 1);
        fflush(stdout);
        _exit(0);
    }
    waitpid(p, NULL, 0);
    return 0;
}
