/* P0.1 file locks: flock (SH/EX/UN/NB) and fcntl POSIX locks (F_SETLK/F_GETLK) */
#define _GNU_SOURCE
#include <stdio.h>
#include <string.h>
#include <errno.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/file.h>
#include <sys/wait.h>
#include <stdlib.h>

static const char *tmpfile_path(void) {
    static char p[256];
    const char *td = getenv("TMPDIR");
    if (!td || !td[0] || access(td, W_OK) != 0) td = "/tmp";
    snprintf(p, sizeof p, "%s/lockprobe.dat", td);
    return p;
}

int main(void) {
    setbuf(stdout, NULL);
    const char *path = tmpfile_path();
    unlink(path);
    int fd = open(path, O_RDWR | O_CREAT | O_TRUNC, 0644);
    printf("open=%d\n", fd >= 0);
    ftruncate(fd, 4096);
    /* flock EX then SH from same fd (replaces), UN */
    printf("flock_EX=%d\n", flock(fd, LOCK_EX) == 0);
    printf("flock_SH=%d\n", flock(fd, LOCK_SH) == 0);
    printf("flock_UN=%d\n", flock(fd, LOCK_UN) == 0);
    /* child holds EX, parent tries NB -> EWOULDBLOCK */
    int pfd[2]; pipe(pfd);
    pid_t pid = fork();
    if (pid == 0) {
        int c = open(path, O_RDWR);
        int r = flock(c, LOCK_EX);
        char b = r == 0 ? '1' : '0';
        write(pfd[1], &b, 1);
        sleep(2);
        _exit(0);
    }
    char b = 0; read(pfd[0], &b, 1);
    printf("child_flock_EX=%c\n", b);
    errno = 0;
    int r = flock(fd, LOCK_EX | LOCK_NB);
    printf("parent_flock_NB_conflict=%d errno=%d\n", r < 0 && (errno == EWOULDBLOCK || errno == EAGAIN), errno);
    waitpid(pid, NULL, 0);
    /* after child exits, parent can lock */
    printf("parent_flock_after=%d\n", flock(fd, LOCK_EX | LOCK_NB) == 0);
    flock(fd, LOCK_UN);

    /* POSIX fcntl locks */
    struct flock fl; memset(&fl, 0, sizeof fl);
    fl.l_type = F_WRLCK; fl.l_whence = SEEK_SET; fl.l_start = 0; fl.l_len = 100;
    printf("fcntl_SETLK_WR=%d\n", fcntl(fd, F_SETLK, &fl) == 0);
    memset(&fl, 0, sizeof fl);
    fl.l_type = F_WRLCK; fl.l_whence = SEEK_SET; fl.l_start = 50; fl.l_len = 100;
    printf("fcntl_SETLK_self_ok=%d\n", fcntl(fd, F_SETLK, &fl) == 0);
    /* F_GETLK on self: no conflict (F_UNLCK) */
    memset(&fl, 0, sizeof fl);
    fl.l_type = F_WRLCK; fl.l_whence = SEEK_SET; fl.l_start = 0; fl.l_len = 100;
    { int g = fcntl(fd, F_GETLK, &fl); printf("fcntl_GETLK_self=%d type=%d\n", g == 0, (int)fl.l_type); }
    /* child tries conflicting lock */
    pid_t pid2 = fork();
    if (pid2 == 0) {
        int c = open(path, O_RDWR);
        struct flock cfl; memset(&cfl, 0, sizeof cfl);
        cfl.l_type = F_WRLCK; cfl.l_whence = SEEK_SET; cfl.l_start = 0; cfl.l_len = 10;
        errno = 0;
        int rc = fcntl(c, F_SETLK, &cfl);
        int cerr = errno;
        printf("child_fcntl_conflict=%d errno=%d\n", rc < 0 && (cerr == EAGAIN || cerr == EACCES), cerr);
        fflush(stdout);
        memset(&cfl, 0, sizeof cfl);
        cfl.l_type = F_WRLCK; cfl.l_whence = SEEK_SET; cfl.l_start = 0; cfl.l_len = 10;
        int g = fcntl(c, F_GETLK, &cfl);
        printf("child_GETLK=%d type=%d pid_pos=%d\n", g == 0, (int)cfl.l_type, cfl.l_pid > 0);
        fflush(stdout);
        _exit(0);
    }
    waitpid(pid2, NULL, 0);
    /* unlock range */
    memset(&fl, 0, sizeof fl);
    fl.l_type = F_UNLCK; fl.l_whence = SEEK_SET; fl.l_start = 0; fl.l_len = 100;
    printf("fcntl_UNLCK=%d\n", fcntl(fd, F_SETLK, &fl) == 0);
    close(fd);
    unlink(path);
    return 0;
}
