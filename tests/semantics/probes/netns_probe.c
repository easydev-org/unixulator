/* P1.6 net namespace: unshare(CLONE_NEWNET) -> child has its own AF_UNIX listener scope */
#define _GNU_SOURCE
#include <stdio.h>
#include <string.h>
#include <errno.h>
#include <unistd.h>
#include <sched.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <stdlib.h>

static int listen_path(const char *path) {
    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    struct sockaddr_un sa; memset(&sa, 0, sizeof sa);
    sa.sun_family = AF_UNIX; strncpy(sa.sun_path, path, sizeof sa.sun_path - 1);
    unlink(path);
    if (bind(fd, (struct sockaddr *)&sa, sizeof sa) != 0) { close(fd); return -1; }
    if (listen(fd, 4) != 0) { close(fd); return -1; }
    return fd;
}

int main(void) {
    setbuf(stdout, NULL);
    const char *td = getenv("TMPDIR");
    if (!td || !td[0] || access(td, W_OK) != 0) td = "/tmp";
    char p[256]; snprintf(p, sizeof p, "%s/netns.sock", td);
    int l = listen_path(p);
    printf("listen_parent=%d\n", l >= 0);
    int r = unshare(CLONE_NEWNET);
    printf("unshare_newnet=%d\n", r == 0);
    pid_t pid = fork();
    if (pid == 0) {
        /* same path in the child's net namespace: bind must succeed (isolated) */
        int c = listen_path(p);
        printf("child_listen_same_path=%d\n", c >= 0);
        if (c >= 0) close(c);
        fflush(stdout);
        _exit(0);
    }
    waitpid(pid, NULL, 0);
    /* parent's listener is still there: a new bind in the parent's ns must fail EADDRINUSE */
    int l2 = listen_path(p);
    printf("parent_rebind_conflict=%d\n", l2 < 0);
    if (l2 >= 0) close(l2);
    if (l >= 0) close(l);
    unlink(p);
    return 0;
}
