/* eventfd(0) + eventfd(semaphore) semantics incl. EAGAIN on empty non-blocking. */
#include <stdio.h>
#include <stdint.h>
#include <unistd.h>
#include <errno.h>
#include <sys/eventfd.h>

int main(void) {
    int fd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
    uint64_t v = 0; ssize_t r = read(fd, &v, 8);
    printf("empty_read_EAGAIN=%d errno=%d\n", r < 0 && errno == EAGAIN, errno);
    uint64_t w = 5; r = write(fd, &w, 8);
    printf("write8=%d\n", r == 8);
    r = read(fd, &v, 8);
    printf("read=%d val=%llu\n", r == 8, (unsigned long long)v);
    close(fd);
    int s = eventfd(0, EFD_NONBLOCK | EFD_SEMAPHORE);
    write(s, &w, 8);
    v = 0; read(s, &v, 8);
    printf("semaphore_returns_one=%d\n", v == 1);
    close(s);
    return 0;
}
