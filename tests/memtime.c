/* memtime.c - exercises the passed-through syscalls (brk/mmap for heap,
 * clock_gettime, getrandom) plus translated write/exit. Output is deterministic
 * (we print booleans / derived values, not wall-clock or pid) so direct vs
 * linuxulator can be compared byte for byte. See tests/run.sh. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <sys/random.h>
#include <unistd.h>

int main(int argc, char **argv) {
    /* heap: glibc grows it via brk/mmap (passthrough) */
    char *p = malloc(64 * 1024);
    if (!p) { puts("alloc-fail"); return 1; }
    for (int i = 0; i < 1024; i++) p[i] = (char)(i & 0x7f);
    long sum = 0;
    for (int i = 0; i < 1024; i++) sum += p[i];
    free(p);

    /* clock_gettime (passthrough): only assert the call succeeds + is monotone */
    struct timespec a, b;
    int ok_a = clock_gettime(CLOCK_MONOTONIC, &a) == 0;
    int ok_b = clock_gettime(CLOCK_MONOTONIC, &b) == 0;
    long mono_ok = (ok_a && ok_b && (b.tv_sec >= a.tv_sec)) ? 1 : 0;

    /* getrandom (passthrough): assert it fills the buffer with *something* */
    unsigned char r[16] = {0};
    ssize_t rn = getrandom(r, sizeof r, 0);
    long rnd_bytes = (rn == (ssize_t)sizeof r) ? (long)sizeof r : -1;

    /* deterministic output */
    printf("argc=%d sum=%ld mono_ok=%ld rnd_bytes=%ld\n",
           argc, sum, mono_ok, rnd_bytes);
    return 0;
}
