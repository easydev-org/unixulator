/* P1.4/P1.7 capabilities + seccomp: capget/capset roundtrip, Seccomp status */
#define _GNU_SOURCE
#include <stdio.h>
#include <string.h>
#include <errno.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/syscall.h>
#include <linux/capability.h>
#include <linux/seccomp.h>
#include <linux/filter.h>
#include <linux/audit.h>
#include <sys/prctl.h>
#include <sys/wait.h>
#include <stdlib.h>

static int status_line(const char *key, char *out, size_t n) {
    FILE *f = fopen("/proc/self/status", "r");
    if (!f) return -1;
    char line[256]; int ok = -1;
    while (fgets(line, sizeof line, f)) {
        if (strncmp(line, key, strlen(key)) == 0) { strncpy(out, line + strlen(key), n - 1); out[n - 1] = 0; ok = 0; break; }
    }
    fclose(f); return ok;
}

int main(void) {
    setbuf(stdout, NULL);
    /* capget */
    struct __user_cap_header_struct h; memset(&h, 0, sizeof h);
    h.version = _LINUX_CAPABILITY_VERSION_3; h.pid = 0;
    struct __user_cap_data_struct d[2]; memset(d, 0, sizeof d);
    printf("capget=%d\n", syscall(SYS_capget, &h, d) == 0);
    printf("cap_eff_nonzero=%d\n", d[0].effective != 0);
    unsigned eff0 = d[0].effective;
    /* capset: drop CAP_NET_RAW(13) then read back */
    unsigned lo = eff0 & ~(1u << 13);
    d[0].effective = lo; d[0].permitted = lo;
    printf("capset=%d\n", syscall(SYS_capset, &h, d) == 0);
    memset(d, 0, sizeof d);
    syscall(SYS_capget, &h, d);
    printf("cap_dropped=%d\n", (d[0].effective & (1u << 13)) == 0);
    char b[128];
    printf("status_CapEff=%d\n", status_line("CapEff:\t", b, sizeof b) == 0 && strlen(b) >= 16);
    /* seccomp: install a trivial allow filter in a child */
    pid_t p = fork();
    if (p == 0) {
        struct sock_filter filt[] = { BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW) };
        struct sock_fprog prog = { .len = 1, .filter = filt };
        prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0);
        int r = syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER, 0, &prog);
        char sb[64] = {0};
        int sl = status_line("Seccomp:\t", sb, sizeof sb);
        printf("seccomp_set=%d status=%d val=%s", r == 0, sl == 0, sl == 0 ? sb : "?\n");
        if (sl == 0 && sb[strlen(sb)-1] != '\n') printf("\n");
        fflush(stdout);
        _exit(0);
    }
    waitpid(p, NULL, 0);
    return 0;
}
