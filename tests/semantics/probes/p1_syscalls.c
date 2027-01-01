/* P1 syscall probes: new Linux personality syscalls behave like the host. */
#define _GNU_SOURCE
#include <stdio.h>
#include <string.h>
#include <errno.h>
#include <unistd.h>
#include <fcntl.h>
#include <dirent.h>
#include <sys/stat.h>
#include <sys/sysinfo.h>
#include <sys/resource.h>
#include <sys/time.h>
#include <sys/times.h>
#include <sys/mman.h>
#include <time.h>
#include <sys/sendfile.h>
#include <sys/uio.h>
#include <stdlib.h>

int main(void) {
    /* scratch dir: pick /tmp (writable on host and guest) using absolute paths */
    char base[128];
    const char *env_td = getenv("TMPDIR");
    const char *cands[3]; int nc = 0;
    if (env_td && env_td[0]) cands[nc++] = env_td;
    cands[nc++] = "/tmp";
    cands[nc] = NULL;
    const char *chosen = NULL;
    for (int i = 0; i < nc; i++) {
        if (access(cands[i], W_OK) == 0 && chdir(cands[i]) == 0) { chosen = cands[i]; break; }
    }
    if (!chosen) { printf("no_tmpdir\n"); return 99; }
    snprintf(base, sizeof base, "%s/p1dir", chosen);
    rmdir(base); mkdir(base, 0755);
    if (chdir(base) != 0) { printf("no_p1dir\n"); return 98; }
    /* creat + getdents (legacy) + fd-relative ops */
    unlink("p1_t.txt");
    int fd = creat("p1_t.txt", 0644);
    printf("creat=%d\n", fd >= 0);
    write(fd, "hello", 5);
    close(fd);
    struct stat st; memset(&st, 0, sizeof st);
    printf("stat=%d size=%lld\n", stat("p1_t.txt", &st) == 0, (long long)st.st_size);
    printf("renameat=%d\n", renameat(AT_FDCWD, "p1_t.txt", AT_FDCWD, "p1_t2.txt") == 0);
    printf("symlinkat=%d\n", symlinkat("p1_t2.txt", AT_FDCWD, "p1_link") == 0);
    char lb[64]; ssize_t ln = readlink("p1_link", lb, sizeof lb - 1);
    if (ln > 0) lb[ln] = 0; else lb[0] = 0;
    printf("readlink=%s\n", lb);
    printf("linkat=%d\n", linkat(AT_FDCWD, "p1_t2.txt", AT_FDCWD, "p1_hard", 0) == 0);
    unlink("p1_hard"); unlink("p1_link");
    /* getdents legacy via getdents64 is not the same; call syscall(78) directly */
    {
        int dfd = open(".", O_RDONLY | O_DIRECTORY);
        char buf[4096];
        long n = syscall(78, dfd, buf, sizeof buf); /* getdents */
        printf("getdents=%d\n", n > 0);
        close(dfd);
    }
    /* sysinfo / getrusage / times */
    struct sysinfo si; memset(&si, 0, sizeof si);
    printf("sysinfo=%d mem_unit=%u\n", sysinfo(&si) == 0, (unsigned)si.mem_unit);
    struct rusage ru; memset(&ru, 0, sizeof ru);
    printf("getrusage=%d\n", getrusage(RUSAGE_SELF, &ru) == 0);
    struct tms tm; memset(&tm, 0, sizeof tm);
    printf("times>=0=%d\n", times(&tm) >= 0);
    /* getpriority/setpriority */
    errno = 0;
    printf("getpriority=%d\n", getpriority(PRIO_PROCESS, 0));
    printf("setpriority=%d\n", setpriority(PRIO_PROCESS, 0, 0) == 0);
    /* setrlimit/getrlimit roundtrip */
    struct rlimit rl; memset(&rl, 0, sizeof rl);
    printf("getrlimit=%d\n", getrlimit(RLIMIT_NOFILE, &rl) == 0);
    /* clock_getres */
    struct timespec cr; memset(&cr, 0, sizeof cr);
    printf("clock_getres=%d nsec=%ld\n", clock_getres(CLOCK_MONOTONIC, &cr) == 0, (long)cr.tv_nsec);
    /* dup3 */
    int pfd[2]; pipe(pfd);
    int d3 = dup3(pfd[0], 99, O_CLOEXEC);
    printf("dup3=%d\n", d3 == 99);
    close(d3); close(pfd[0]); close(pfd[1]);
    /* preadv/pwritev */
    int f2 = open("p1_t2.txt", O_RDWR);
    struct iovec iovw = { .iov_base = "XYZ", .iov_len = 3 };
    ssize_t pw = pwritev(f2, &iovw, 1, 1);
    char rb[4] = {0};
    struct iovec iovr = { .iov_base = rb, .iov_len = 3 };
    ssize_t pr = preadv(f2, &iovr, 1, 1);
    printf("pwritev=%d preadv=%d data=%s\n", pw == 3, pr == 3, rb);
    close(f2);
    /* sendfile */
    int in = open("p1_t2.txt", O_RDONLY);
    int out = open("p1_out.txt", O_WRONLY | O_CREAT | O_TRUNC, 0644);
    off_t off = 0;
    ssize_t sf = sendfile(out, in, &off, 5);
    printf("sendfile=%d off=%lld\n", sf == 5, (long long)off);
    close(in); close(out); unlink("p1_out.txt"); unlink("p1_t2.txt");
    /* mincore */
    void *p = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    memset(p, 1, 4096);
    unsigned char vec[1] = {0};
    printf("mincore=%d\n", p != MAP_FAILED && mincore(p, 4096, vec) == 0);
    if (p != MAP_FAILED) munmap(p, 4096);
    /* mremap grow with MREMAP_MAYMOVE */
    void *m = mmap(NULL, 8192, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    memset(m, 0x5a, 8192);
    void *m2 = (m != MAP_FAILED) ? mremap(m, 8192, 16384, MREMAP_MAYMOVE) : MAP_FAILED;
    printf("mremap=%d\n", m2 != MAP_FAILED);
    if (m2 != MAP_FAILED) { unsigned char *c = m2; printf("mremap_data=%d\n", c[0] == 0x5a && c[8191] == 0x5a); munmap(m2, 16384); }
    /* pidfd_open + pidfd_send_signal(self, 0) */
    int pfd2 = syscall(434, getpid(), 0);
    printf("pidfd_open=%d\n", pfd2 >= 0);
    if (pfd2 >= 0) { printf("pidfd_send_signal0=%d\n", syscall(424, pfd2, 0, 0, 0) == 0); close(pfd2); }
    return 0;
}
