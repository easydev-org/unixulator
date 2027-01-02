/* P1.5 cgroup2 virtual fs: /sys/fs/cgroup tree, mkdir, control files read/write */
#define _GNU_SOURCE
#include <stdio.h>
#include <string.h>
#include <errno.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <stdlib.h>

static int rd(const char *p, char *buf, size_t n) {
    int fd = open(p, O_RDONLY); if (fd < 0) return -1;
    ssize_t r = read(fd, buf, n - 1); close(fd);
    if (r < 0) return -1; buf[r] = 0; return (int)r;
}
static int wr(const char *p, const char *s) {
    int fd = open(p, O_WRONLY); if (fd < 0) return -1;
    ssize_t r = write(fd, s, strlen(s)); close(fd); return (int)r;
}

int main(void) {
    setbuf(stdout, NULL);
    struct stat st;
    printf("cgroup_dir=%d\n", stat("/sys/fs/cgroup", &st) == 0 && S_ISDIR(st.st_mode));
    char b[256];
    printf("controllers=%d\n", rd("/sys/fs/cgroup/cgroup.controllers", b, sizeof b) > 0 && strstr(b, "memory") != NULL);
    printf("memory_max_root=%d\n", rd("/sys/fs/cgroup/memory.max", b, sizeof b) > 0 && strncmp(b, "max", 3) == 0);
    printf("mkdir=%d\n", mkdir("/sys/fs/cgroup/testcg", 0755) == 0);
    printf("subdir_controllers=%d\n", rd("/sys/fs/cgroup/testcg/cgroup.controllers", b, sizeof b) > 0 && strstr(b, "cpu") != NULL);
    printf("write_procs=%d\n", wr("/sys/fs/cgroup/testcg/cgroup.procs", "1234\n") > 0);
    printf("read_procs=%d\n", rd("/sys/fs/cgroup/testcg/cgroup.procs", b, sizeof b) > 0 && strstr(b, "1234") != NULL);
    printf("write_memory_max=%d\n", wr("/sys/fs/cgroup/testcg/memory.max", "134217728\n") > 0);
    printf("read_memory_max=%d\n", rd("/sys/fs/cgroup/testcg/memory.max", b, sizeof b) > 0 && strncmp(b, "134217728", 9) == 0);
    printf("write_cpu_max=%d\n", wr("/sys/fs/cgroup/testcg/cpu.max", "50000 100000\n") > 0);
    printf("read_cpu_max=%d\n", rd("/sys/fs/cgroup/testcg/cpu.max", b, sizeof b) > 0 && strncmp(b, "50000", 5) == 0);
    printf("write_pids_max=%d\n", wr("/sys/fs/cgroup/testcg/pids.max", "64\n") > 0);
    printf("read_pids_max=%d\n", rd("/sys/fs/cgroup/testcg/pids.max", b, sizeof b) > 0 && strncmp(b, "64", 2) == 0);
    printf("rmdir=%d\n", rmdir("/sys/fs/cgroup/testcg") == 0);
    printf("rmdir_gone=%d\n", stat("/sys/fs/cgroup/testcg", &st) < 0);
    return 0;
}
