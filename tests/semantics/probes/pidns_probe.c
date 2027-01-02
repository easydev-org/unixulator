/* P1.3 pid namespace: unshare(CLONE_NEWPID) -> child is pid 1 in the new ns, parent keeps its pid */
#define _GNU_SOURCE
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <sched.h>
#include <sys/wait.h>
#include <stdlib.h>

static int status_nspid(pid_t *out) {
    FILE *f = fopen("/proc/self/status", "r"); if (!f) return 0;
    char line[256]; int ok = 0;
    while (fgets(line, sizeof line, f)) {
        if (strncmp(line, "NSpid:", 6) == 0) { *out = (pid_t)atoi(line + 6); ok = 1; break; }
    }
    fclose(f); return ok;
}

int main(void) {
    setbuf(stdout, NULL);
    pid_t me = getpid();
    printf("root_getpid_positive=%d\n", me > 0);
    int r = unshare(CLONE_NEWPID);
    printf("unshare_newpid=%d\n", r == 0);
    /* the calling process stays in the old ns (Linux semantics) */
    printf("self_still_same=%d\n", getpid() == me);
    pid_t p = fork();
    if (p == 0) {
        pid_t c = getpid();
        pid_t nsp = 0; int has = status_nspid(&nsp);
        printf("child_pid=%d child_is_1=%d has_nspid=%d nspid_is_1=%d\n", (int)c, c == 1, has, nsp == 1);
        fflush(stdout);
        _exit(0);
    }
    waitpid(p, NULL, 0);
    printf("parent_after=%d\n", getpid() == me);
    return 0;
}
