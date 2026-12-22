// android_ashmem.c — /dev/ashmem + memfd sealing smoke test for linuxserver.
// Uses raw syscalls (no libc), runs as an Android PIE ELF under linker64.
#include <stdint.h>
#include <stddef.h>

#define SYS_read 0
#define SYS_write 1
#define SYS_open 2
#define SYS_close 3
#define SYS_fstat 5
#define SYS_mmap 9
#define SYS_ioctl 16
#define SYS_exit 60
#define SYS_fcntl 72
#define SYS_ftruncate 77
#define SYS_memfd_create 319

static inline long sys6(long nr, long a1, long a2, long a3, long a4, long a5, long a6) {
    long r;
    register long r10 __asm__("r10") = a4;
    register long r8 __asm__("r8") = a5;
    register long r9 __asm__("r9") = a6;
    __asm__ volatile("syscall" : "=a"(r) : "a"(nr), "D"(a1), "S"(a2), "d"(a3), "r"(r10), "r"(r8), "r"(r9) : "rcx", "r11", "memory");
    return r;
}
#define SYS_(nr, a1, a2, a3, a4, a5, a6) sys6(nr, (long)(a1), (long)(a2), (long)(a3), (long)(a4), (long)(a5), (long)(a6))

static void out(const char* s) { long n = 0; while (s[n]) n++; SYS_(SYS_write, 1, s, n, 0, 0, 0); }
static void outdec(long v) {
    char b[24]; int i = 24; b[--i] = 0;
    if (v == 0) b[--i] = '0';
    if (v < 0) { out("-"); v = -v; }
    while (v > 0) { b[--i] = '0' + v % 10; v /= 10; }
    out(&b[i]);
}

#define ASHMEM_SET_NAME 0x41007701UL
#define ASHMEM_GET_NAME 0x81007702UL
#define ASHMEM_SET_SIZE 0x40087703UL
#define ASHMEM_GET_SIZE 0x00007704UL
#define ASHMEM_SET_PROT_MASK 0x40087705UL
#define ASHMEM_GET_PROT_MASK 0x00007706UL
#define F_ADD_SEALS 1033
#define F_GET_SEALS 1034

struct stat_x86_64 {
    uint64_t st_dev, st_ino, st_nlink;
    uint32_t st_mode, st_uid, st_gid, __pad0;
    uint64_t st_rdev;
    int64_t st_size;
    int64_t st_blksize, st_blocks;
    /* ... */
};

int main(void) {
    int fd = (int)SYS_(SYS_open, "/dev/ashmem", 2 | 0x80000, 0, 0, 0, 0);
    out("ashmem open="); outdec(fd); out("\n");
    if (fd < 0) { out("ASHMEM_FAIL\n"); return 1; }

    struct stat_x86_64 st;
    for (unsigned i = 0; i < sizeof(st); i++) ((char*)&st)[i] = 0;
    long r = SYS_(SYS_fstat, fd, &st, 0, 0, 0, 0);
    out("fstat r="); outdec(r);
    out(" mode="); outdec(st.st_mode);
    out(" rdev="); outdec(st.st_rdev); out("\n");
    if (r != 0 || (st.st_mode & 0170000) != 0020000 || st.st_rdev == 0) { out("ASHMEM_FAIL\n"); return 1; }

    char name[256];
    for (int i = 0; i < 256; i++) name[i] = 0;
    const char* nm = "test-region";
    for (int i = 0; nm[i]; i++) name[i] = nm[i];
    r = SYS_(SYS_ioctl, fd, ASHMEM_SET_NAME, name, 0, 0, 0);
    out("SET_NAME r="); outdec(r); out("\n");
    if (r != 0) { out("ASHMEM_FAIL\n"); return 1; }
    r = SYS_(SYS_ioctl, fd, ASHMEM_SET_SIZE, 0x3000, 0, 0, 0);
    out("SET_SIZE r="); outdec(r); out("\n");
    if (r != 0) { out("ASHMEM_FAIL\n"); return 1; }
    long sz = SYS_(SYS_ioctl, fd, ASHMEM_GET_SIZE, 0, 0, 0, 0);
    out("GET_SIZE="); outdec(sz); out("\n");
    if (sz != 0x3000) { out("ASHMEM_FAIL\n"); return 1; }
    r = SYS_(SYS_ioctl, fd, ASHMEM_SET_PROT_MASK, 3, 0, 0, 0);
    long pm = SYS_(SYS_ioctl, fd, ASHMEM_GET_PROT_MASK, 0, 0, 0, 0);
    out("SET_PROT r="); outdec(r); out(" GET_PROT="); outdec(pm); out("\n");
    if (pm != 3) { out("ASHMEM_FAIL\n"); return 1; }

    // MAP_SHARED | PROT_READ|PROT_WRITE
    long base = SYS_(SYS_mmap, 0, 0x3000, 3, 1, fd, 0);
    out("mmap="); outdec(base); out("\n");
    if (base < 0) { out("ASHMEM_FAIL\n"); return 1; }
    volatile uint32_t* p = (volatile uint32_t*)base;
    p[0] = 0xdeadbeef;
    p[1024] = 0x12345678; // page 1
    if (p[0] != 0xdeadbeef || p[1024] != 0x12345678) { out("ASHMEM_FAIL\n"); return 1; }
    out("mmap rw ok\n");

    long r2 = SYS_(SYS_ioctl, fd, ASHMEM_SET_SIZE, 0x4000, 0, 0, 0);
    out("resize different r="); outdec(r2); out(" (expect -22)\n");
    if (r2 != -22) { out("ASHMEM_FAIL\n"); return 1; }

    // memfd_create + sealing (libcutils' memfd fallback path)
    long mfd = SYS_(SYS_memfd_create, "test_android_memfd", 0x80001 /*CLOEXEC|ALLOW_SEALING*/, 0, 0, 0, 0);
    out("memfd="); outdec(mfd); out("\n");
    if (mfd < 0) { out("ASHMEM_FAIL\n"); return 1; }
    r = SYS_(SYS_ftruncate, mfd, 0x2000, 0, 0, 0, 0);
    out("memfd ftruncate r="); outdec(r); out("\n");
    r = SYS_(SYS_fcntl, mfd, F_ADD_SEALS, 0x2 | 0x4 /*GROW|SHRINK*/, 0, 0, 0);
    out("F_ADD_SEALS r="); outdec(r); out("\n");
    if (r != 0) { out("ASHMEM_FAIL\n"); return 1; }
    long seals = SYS_(SYS_fcntl, mfd, F_GET_SEALS, 0, 0, 0, 0);
    out("F_GET_SEALS="); outdec(seals); out("\n");
    if (seals != 6) { out("ASHMEM_FAIL\n"); return 1; }
    struct stat_x86_64 mst;
    for (unsigned i = 0; i < sizeof(mst); i++) ((char*)&mst)[i] = 0;
    SYS_(SYS_fstat, mfd, &mst, 0, 0, 0, 0);
    out("memfd fstat mode="); outdec(mst.st_mode); out(" size="); outdec(mst.st_size); out("\n");
    if ((mst.st_mode & 0170000) != 0100000 || mst.st_size != 0x2000) { out("ASHMEM_FAIL\n"); return 1; }

    out("ASHMEM_OK\n");
    return 0;
}

__attribute__((naked)) void _start(void) {
    __asm__ volatile(
        "xor %rbp, %rbp\n"
        "mov %rsp, %rdi\n"
        "and $-16, %rsp\n"
        "call main\n"
        "mov %eax, %edi\n"
        "mov $60, %eax\n"
        "syscall\n"
        "hlt\n");
}
