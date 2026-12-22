// android_maps_test.c — verify /proc/self/stat + /proc/self/maps synthesis
// that bionic's pthread_getattr_np relies on (stack limits).
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <pthread.h>

int main(void) {
    char buf[2048];
    FILE* f = fopen("/proc/self/stat", "re");
    if (!f) { printf("MAPSTEST_FAIL open stat\n"); return 1; }
    if (!fgets(buf, sizeof(buf), f)) { printf("MAPSTEST_FAIL read stat\n"); return 1; }
    fclose(f);
    printf("stat=%s", buf);

    f = fopen("/proc/self/maps", "re");
    if (!f) { printf("MAPSTEST_FAIL open maps\n"); return 1; }
    int has_stack = 0, has_named = 0;
    while (fgets(buf, sizeof(buf), f)) {
        if (strstr(buf, "[stack]")) has_stack = 1;
        if (strstr(buf, "/system/bin/linker64")) has_named = 1;
    }
    fclose(f);
    printf("has_stack=%d has_named=%d\n", has_stack, has_named);

    pthread_attr_t attr;
    if (pthread_getattr_np(pthread_self(), &attr) != 0) {
        printf("MAPSTEST_FAIL pthread_getattr_np\n");
        return 1;
    }
    void* stk; size_t stksz;
    pthread_attr_getstack(&attr, &stk, &stksz);
    printf("stack=%p size=%zu\n", stk, stksz);
    pthread_attr_destroy(&attr);
    if (!has_stack || !has_named || stk == 0 || stksz == 0) {
        printf("MAPSTEST_FAIL\n");
        return 1;
    }
    printf("MAPSTEST_OK\n");
    return 0;
}

__attribute__((naked)) void _start(void) {
    __asm__ volatile("xor %rbp,%rbp\n mov %rsp,%rdi\n and $-16,%rsp\n call main\n mov %eax,%edi\n mov $60,%eax\n syscall\n hlt\n");
}
