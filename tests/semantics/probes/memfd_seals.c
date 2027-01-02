/* P0.5 memfd seals: MFD_ALLOW_SEALING, F_ADD_SEALS/F_GET_SEALS, enforce SHRINK/GROW/WRITE/SEAL */
#define _GNU_SOURCE
#include <stdio.h>
#include <string.h>
#include <errno.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/mman.h>
#include <stdlib.h>

int main(void) {
    setbuf(stdout, NULL);
    int fd = memfd_create("m", MFD_CLOEXEC | MFD_ALLOW_SEALING);
    printf("create=%d\n", fd >= 0);
    ftruncate(fd, 4096);
    write(fd, "abc", 3);
    printf("get_seals_0=%d\n", fcntl(fd, F_GET_SEALS) == 0);
    printf("add_grow=%d\n", fcntl(fd, F_ADD_SEALS, F_SEAL_GROW) == 0);
    printf("grow_fail=%d\n", ftruncate(fd, 8192) < 0 && errno == EPERM);
    printf("shrink_ok=%d\n", ftruncate(fd, 1024) == 0);
    printf("add_write=%d\n", fcntl(fd, F_ADD_SEALS, F_SEAL_WRITE) == 0);
    errno = 0;
    ssize_t w = write(fd, "z", 1);
    printf("write_fail=%d errno=%d\n", w < 0 && errno == EPERM, errno);
    printf("add_seal=%d\n", fcntl(fd, F_ADD_SEALS, F_SEAL_SEAL) == 0);
    printf("add_after_seal_fail=%d\n", fcntl(fd, F_ADD_SEALS, F_SEAL_SHRINK) < 0 && errno == EPERM);
    printf("get_seals_mask=%x\n", (unsigned)fcntl(fd, F_GET_SEALS));
    /* memfd without MFD_ALLOW_SEALING: F_ADD_SEALS -> EPERM */
    int fd2 = memfd_create("n", 0);
    errno = 0;
    printf("no_sealing_fail=%d\n", fcntl(fd2, F_ADD_SEALS, F_SEAL_WRITE) < 0 && errno == EPERM);
    close(fd); close(fd2);
    return 0;
}
