/* P0.2 inotify: create/write/modify/delete/rename events, masks, nonblocking */
#define _GNU_SOURCE
#include <stdio.h>
#include <string.h>
#include <errno.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/inotify.h>
#include <sys/stat.h>
#include <stdlib.h>

/* Drain one read() buffer and collect all events it holds. */
static int read_events(int fd, unsigned *mask_out, char *first_name, size_t namelen, int *count) {
    char buf[8192];
    ssize_t n = read(fd, buf, sizeof buf);
    if (n <= 0) return -1;
    int off = 0; *count = 0;
    while (off + (int)sizeof(struct inotify_event) <= (int)n) {
        struct inotify_event *ev = (struct inotify_event *)(buf + off);
        if ((*count)++ == 0 && first_name) {
            if (ev->len > 0) { size_t l = ev->len < namelen - 1 ? ev->len : namelen - 1; memcpy(first_name, buf + off + sizeof(*ev), l); first_name[l] = 0; }
            else first_name[0] = 0;
        }
        *mask_out |= ev->mask;
        off += sizeof(struct inotify_event) + ev->len;
    }
    return 0;
}

int main(void) {
    setbuf(stdout, NULL);
    const char *td = getenv("TMPDIR");
    if (!td || !td[0] || access(td, W_OK) != 0) td = "/tmp";
    char dir[256], f1[256], f2[256];
    snprintf(dir, sizeof dir, "%s/ino_dir", td);
    snprintf(f1, sizeof f1, "%s/ino_dir/a.txt", td);
    snprintf(f2, sizeof f2, "%s/ino_dir/b.txt", td);
    mkdir(dir, 0755);
    unlink(f1); unlink(f2); rmdir(dir); mkdir(dir, 0755);

    int fd = inotify_init1(IN_NONBLOCK | IN_CLOEXEC);
    printf("init=%d\n", fd >= 0);
    /* non-blocking empty read -> EAGAIN */
    { char b[64]; ssize_t r = read(fd, b, sizeof b); printf("empty_read_EAGAIN=%d\n", r < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)); }
    int wd = inotify_add_watch(fd, dir, IN_CREATE | IN_DELETE | IN_MODIFY | IN_MOVED_FROM | IN_MOVED_TO | IN_CLOSE_WRITE);
    printf("add_watch=%d\n", wd >= 0);
    int f = open(f1, O_CREAT | O_WRONLY, 0644);
    write(f, "hi", 2);
    close(f);
    char nm[256];
    int n = 0; unsigned mask = 0; int cnt = 0;
    while (read_events(fd, &mask, nm, sizeof nm, &cnt) == 0) { if (n == 0) printf("first_name=%s\n", nm); n += cnt; if (n > 20) break; }
    printf("create_seen=%d\n", (mask & IN_CREATE) != 0);
    printf("modify_seen=%d\n", (mask & IN_MODIFY) != 0);
    printf("close_write_seen=%d\n", (mask & IN_CLOSE_WRITE) != 0);
    /* rename */
    rename(f1, f2);
    mask = 0; n = 0;
    while (read_events(fd, &mask, NULL, 0, &cnt) == 0) { n += cnt; if (n > 20) break; }
    printf("moved_from_seen=%d moved_to_seen=%d\n", (mask & IN_MOVED_FROM) != 0, (mask & IN_MOVED_TO) != 0);
    /* delete */
    unlink(f2);
    mask = 0; n = 0;
    while (read_events(fd, &mask, NULL, 0, &cnt) == 0) { n += cnt; if (n > 20) break; }
    printf("delete_seen=%d\n", (mask & IN_DELETE) != 0);
    /* rm_watch */
    printf("rm_watch=%d\n", inotify_rm_watch(fd, wd) == 0);
    close(fd);
    rmdir(dir);
    return 0;
}
