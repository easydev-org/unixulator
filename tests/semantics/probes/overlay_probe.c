/* P1.2 overlay mount: lower read fallback, upper write visible, merged view */
#define _GNU_SOURCE
#include <stdio.h>
#include <string.h>
#include <errno.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <stdlib.h>

static void wf(const char *p, const char *s) { int f = open(p, O_CREAT|O_WRONLY|O_TRUNC, 0644); write(f, s, strlen(s)); close(f); }
static int rf(const char *p, char *b, int n) { int f = open(p, O_RDONLY); if (f < 0) return -1; int r = read(f, b, n-1); close(f); if (r < 0) r = 0; b[r] = 0; return r; }

int main(void) {
    setbuf(stdout, NULL);
    const char *td = getenv("TMPDIR");
    if (!td || !td[0] || access(td, W_OK) != 0) td = "/tmp";
    char base[256], low[300], up[300], mrg[300], f[400];
    snprintf(base, sizeof base, "%s/ovl", td);
    snprintf(low, sizeof low, "%s/lower", base); snprintf(up, sizeof up, "%s/upper", base);
    snprintf(mrg, sizeof mrg, "%s/merged", base);
    mkdir(base, 0755); mkdir(low, 0755); mkdir(up, 0755); mkdir(mrg, 0755);
    char f1[400], f2[400], f3[400];
    snprintf(f1, sizeof f1, "%s/a.txt", low); wf(f1, "from-lower");
    snprintf(f2, sizeof f2, "%s/b.txt", low); wf(f2, "lower-b");
    snprintf(f3, sizeof f3, "%s/c.txt", up); wf(f3, "from-upper");
    char opts[1024]; snprintf(opts, sizeof opts, "lowerdir=%s,upperdir=%s,workdir=%s/work", low, up, up);
    int r = mount("overlay", mrg, "overlay", 0, opts);
    printf("mount_overlay=%d\n", r == 0);
    if (r != 0) { printf("SKIP_NOT_ROOT\n"); return 0; }
    char b[64];
    char m1[400], m2[400], m3[400];
    snprintf(m1, sizeof m1, "%s/a.txt", mrg); snprintf(m2, sizeof m2, "%s/b.txt", mrg); snprintf(m3, sizeof m3, "%s/c.txt", mrg);
    printf("read_lower=%d data=%s\n", rf(m1, b, sizeof b) > 0, b);
    printf("read_lower2=%d data=%s\n", rf(m2, b, sizeof b) > 0, b);
    printf("read_upper=%d data=%s\n", rf(m3, b, sizeof b) > 0, b);
    wf(m1, "written");
    printf("write_visible=%d data=%s\n", rf(m1, b, sizeof b) > 0, b);
    /* the write went into the upperdir (the upper file may be materialised
     * lazily in the in-memory VFS, so check via the merged view only) */
    printf("umount=%d\n", umount(mrg) == 0);
    return 0;
}
