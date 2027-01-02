/* P0.4 /proc + /sys completeness: status fields, mountinfo, maps, cpuinfo, meminfo */
#define _GNU_SOURCE
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <stdlib.h>

static int has(const char *path, const char *needle) {
    int fd = open(path, O_RDONLY);
    if (fd < 0) return 0;
    char buf[8192]; ssize_t n = read(fd, buf, sizeof buf - 1);
    close(fd);
    if (n <= 0) return 0;
    buf[n] = 0;
    return strstr(buf, needle) != NULL;
}

int main(void) {
    setbuf(stdout, NULL);
    printf("status_Name=%d\n", has("/proc/self/status", "Name:"));
    printf("status_CapEff=%d\n", has("/proc/self/status", "CapEff:"));
    printf("status_Seccomp=%d\n", has("/proc/self/status", "Seccomp:"));
    printf("status_NoNewPrivs=%d\n", has("/proc/self/status", "NoNewPrivs:"));
    printf("status_Threads=%d\n", has("/proc/self/status", "Threads:"));
    printf("mountinfo_root=%d\n", has("/proc/self/mountinfo", " / / "));
    printf("mountinfo_proc=%d\n", has("/proc/self/mountinfo", " /proc "));
    printf("maps_present=%d\n", has("/proc/self/maps", "r-xp"));
    printf("cpuinfo=%d\n", has("/proc/cpuinfo", "processor"));
    printf("meminfo=%d\n", has("/proc/meminfo", "MemTotal:"));
    printf("version=%d\n", has("/proc/version", "Linux version"));
    printf("uptime=%d\n", has("/proc/uptime", "."));
    printf("loadavg=%d\n", has("/proc/loadavg", "."));
    printf("self_cgroup=%d\n", has("/proc/self/cgroup", "0::"));
    return 0;
}
