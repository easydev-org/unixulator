// linux_vm_init.c — PID 1 for the QEMU/KVM Linux VM benchmark arm.
// Mounts proc/sys/devtmpfs, unpacks the /dev/initrd cpio (newc) into a tmpfs
// root, then execs /bench with argv ["/bench", "/benchchild", "/bench.dat"].
#include <unistd.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <string.h>
#include <stdlib.h>

static char buf[65536];

static void mkdir_p(const char *p) {
    char tmp[128];
    size_t n = strlen(p);
    if (n >= sizeof(tmp)) return;
    memcpy(tmp, p, n + 1);
    for (char *q = tmp + 1; *q; q++) {
        if (*q == '/') { *q = 0; mkdir(tmp, 0755); *q = '/'; }
    }
    mkdir(tmp, 0755);
}

// Extract a newc cpio from fd into /root
static int unpack(int fd) {
    for (;;) {
        char hdr[110];
        int got = 0;
        while (got < 110) {
            int r = read(fd, hdr + got, 110 - got);
            if (r <= 0) return -1;
            got += r;
        }
        if (memcmp(hdr, "070701", 6) != 0) return -1;
        unsigned long mode = strtoul(hdr + 14, 0, 16);
        unsigned long fsize = strtoul(hdr + 54, 0, 16);
        unsigned long nsize = strtoul(hdr + 94, 0, 16);
        char name[256];
        if (nsize >= sizeof(name)) return -1;
        got = 0;
        while ((unsigned long)got < nsize) {
            int r = read(fd, name + got, nsize - got);
            if (r <= 0) return -1;
            got += r;
        }
        name[nsize] = 0;
        unsigned long pad = (4 - ((110 + nsize) % 4)) % 4;
        if (pad) { char d[4]; if (read(fd, d, pad) != (int)pad) return -1; }
        if (strcmp(name, "TRAILER!!!") == 0) return 0;
        char path[300];
        snprintf(path, sizeof(path), "/root/%s", name);
        if ((mode & 0170000) == 0040000) {
            mkdir_p(path);
        } else {
            int out = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0755);
            if (out < 0) return -1;
            unsigned long left = fsize;
            while (left > 0) {
                int want = left > sizeof(buf) ? sizeof(buf) : (int)left;
                int r = read(fd, buf, want);
                if (r <= 0) return -1;
                int off = 0;
                while (off < r) {
                    int w = write(out, buf + off, r - off);
                    if (w <= 0) return -1;
                    off += w;
                }
                left -= r;
            }
            close(out);
        }
        unsigned long fpad = (4 - (fsize % 4)) % 4;
        if (fpad) { char d[4]; if (read(fd, d, fpad) != (int)fpad) return -1; }
    }
}

void _start(void) {
    mount("proc", "/proc", "proc", 0, 0);
    mount("sysfs", "/sys", "sysfs", 0, 0);
    mount("devtmpfs", "/dev", "devtmpfs", 0, 0);
    mkdir_p("/root");
    mount("tmpfs", "/root", "tmpfs", 0, "size=128m");
    int fd = open("/dev/initrd", O_RDONLY);
    if (fd < 0) {
        write(1, "NO-INITRD\n", 10);
        for (;;) pause();
    }
    if (unpack(fd) != 0) {
        write(1, "UNPACK-FAIL\n", 12);
        for (;;) pause();
    }
    close(fd);
    chdir("/root");
    char *av[] = { "/root/bench", "/root/benchchild", "/root/bench.dat", 0 };
    char *ep[] = { "PATH=/bin:/usr/bin", "HOME=/root", 0 };
    execve("/root/bench", av, ep);
    write(1, "EXEC-FAIL\n", 10);
    for (;;) pause();
}
