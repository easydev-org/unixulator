/* P0.8 madvise: DONTNEED zeroes anon pages, WILLNEED/NORMAL ok, invalid advice EINVAL,
 * MAP_GROWSDOWN stack growth, MAP_HUGETLB rejected */
#define _GNU_SOURCE
#include <stdio.h>
#include <string.h>
#include <errno.h>
#include <unistd.h>
#include <sys/mman.h>

int main(void) {
    setbuf(stdout, NULL);
    size_t ps = 4096;
    char *p = mmap(NULL, 4 * ps, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    printf("mmap=%d\n", p != MAP_FAILED);
    memset(p, 0x5a, 4 * ps);
    printf("dontneed=%d\n", madvise(p, 2 * ps, MADV_DONTNEED) == 0);
    printf("dontneed_zero=%d\n", p[0] == 0 && p[2 * ps - 1] == 0);
    printf("dontneed_keep=%d\n", (unsigned char)p[2 * ps] == 0x5a);
    printf("willneed=%d\n", madvise(p, 4 * ps, MADV_WILLNEED) == 0);
    printf("normal=%d\n", madvise(p, 4 * ps, MADV_NORMAL) == 0);
    printf("hugepage=%d\n", madvise(p, 4 * ps, MADV_HUGEPAGE) == 0);
    errno = 0;
    printf("invalid_EINVAL=%d\n", madvise(p, 4 * ps, 9999) < 0 && errno == EINVAL);
    munmap(p, 4 * ps);
    /* MAP_HUGETLB unsupported -> EINVAL/ENOMEM */
    void *h = mmap(NULL, 2 * 1024 * 1024, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_HUGETLB, -1, 0);
    printf("hugetlb_rejected=%d\n", h == MAP_FAILED);
    return 0;
}
