/* execve must honour "#!" interpreters (treeland-user-wrapper is a bash
 * script; missing shebang support broke deepin). */
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <sys/wait.h>
#include <sys/stat.h>
#include <string.h>

int main(int argc, char **argv) {
    (void)argc; (void)argv;
    const char *td = getenv("TMPDIR");
    char path[256];
    snprintf(path, sizeof path, "%s/ux_shebang_probe.sh", (td && td[0]) ? td : "/tmp");
    FILE *f = fopen(path, "w");
    if (!f) { printf("cannot_write\n"); return 1; }
    fprintf(f, "#!/bin/sh\necho SHEBANG_OK:$1\n");
    fclose(f);
    chmod(path, 0755);
    int p[2]; pipe(p);
    pid_t pid = fork();
    if (pid == 0) {
        dup2(p[1], 1); close(p[0]); close(p[1]);
        execl(path, path, "arg1", NULL);
        _exit(127);
    }
    close(p[1]);
    char buf[128] = {0};
    ssize_t n = read(p[0], buf, sizeof buf - 1);
    int st = 0; waitpid(pid, &st, 0);
    printf("shebang_out=%.*s", (int)n, buf);
    printf("exit=%d\n", WIFEXITED(st) ? WEXITSTATUS(st) : -1);
    unlink(path);
    return 0;
}
