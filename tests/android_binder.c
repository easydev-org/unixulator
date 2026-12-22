// btest.c — binder client test on linuxserver:
//   1. fork + exec servicemanager, wait for it to become context manager
//   2. open /dev/binder, BINDER_VERSION, mmap
//   3. transact(getService "manager") on handle 0, parse BR_REPLY
#include <stdint.h>
#include <stddef.h>

#define SYS_read 0
#define SYS_write 1
#define SYS_open 2
#define SYS_close 3
#define SYS_mmap 9
#define SYS_ioctl 16
#define SYS_nanosleep 35
#define SYS_fork 57
#define SYS_execve 59
#define SYS_exit 60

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
static void outhex(uint64_t v) {
    char b[19]; b[0] = '0'; b[1] = 'x';
    for (int i = 0; i < 16; i++) { int d = (v >> (60 - i * 4)) & 0xf; b[2 + i] = d < 10 ? '0' + d : 'a' + d - 10; }
    b[18] = 0; out(b);
}
static void outdec(long v) {
    char b[24]; int i = 24; b[--i] = 0;
    if (v == 0) b[--i] = '0';
    while (v > 0) { b[--i] = '0' + v % 10; v /= 10; }
    out(&b[i]);
}

typedef uint64_t binder_size_t;
typedef uint64_t binder_uintptr_t;
struct binder_write_read {
    binder_size_t write_size, write_consumed;
    binder_uintptr_t write_buffer;
    binder_size_t read_size, read_consumed;
    binder_uintptr_t read_buffer;
};
struct binder_transaction_data {
    union { uint32_t handle; binder_uintptr_t ptr; } target;
    binder_uintptr_t cookie;
    uint32_t code, flags;
    int32_t sender_pid;
    uint32_t sender_euid;
    binder_size_t data_size, offsets_size;
    union { struct { binder_uintptr_t buffer, offsets; } ptr; uint8_t buf[8]; } data;
};

#define BINDER_WRITE_READ 0xc0306201
#define BINDER_VERSION 0xc0046209
#define BINDER_SET_MAX_THREADS 0x40046205
#define BINDER_MMAP_SIZE (128 * 1024)
#define BC_TRANSACTION 0x40406300
#define BC_REPLY 0x40406301
#define BR_TRANSACTION 0x80407202
#define BR_REPLY 0x80407203
#define BR_TRANSACTION_COMPLETE 0x7206
#define BR_DEAD_REPLY 0x7205
#define BR_FAILED_REPLY 0x7211

static int bfd;
static uint8_t wbuf[1024];
static uint8_t rbuf[1024];

static uint8_t* put32(uint8_t* p, uint32_t v) { *(uint32_t*)p = v; return p + 4; }

static int wait_reply(struct binder_transaction_data* out_tr) {
    for (int round = 0; round < 10; round++) {
        struct binder_write_read bwr;
        __builtin_memset(&bwr, 0, sizeof(bwr));
        bwr.write_size = 0; bwr.write_buffer = (uintptr_t)wbuf;
        bwr.read_size = 512; bwr.read_buffer = (uintptr_t)rbuf;
        int r = SYS_(SYS_ioctl, bfd, BINDER_WRITE_READ, &bwr, 0, 0, 0);
        if (r < 0) { out("read ioctl r="); outdec(r); out("\n"); return -1; }
        if (bwr.read_consumed < 4) { out("no data consumed\n"); continue; }
        uint32_t cmd = *(uint32_t*)rbuf;
        out("cmd="); outhex(cmd); out("\n");
        if (cmd == BR_TRANSACTION_COMPLETE) continue;
        if (cmd == BR_REPLY) {
            *out_tr = *(struct binder_transaction_data*)(rbuf + 4);
            return 0;
        }
        if (cmd == BR_DEAD_REPLY) { out("DEAD_REPLY\n"); return -1; }
        if (cmd == BR_FAILED_REPLY) { out("FAILED_REPLY\n"); return -1; }
    }
    return -1;
}

static int transact(uint32_t handle, uint32_t code, const uint8_t* data, size_t len) {
    uint8_t* p = wbuf;
    p = put32(p, BC_TRANSACTION);
    struct binder_transaction_data* tr = (struct binder_transaction_data*)p;
    __builtin_memset(tr, 0, sizeof(*tr));
    tr->target.handle = handle;
    tr->code = code;
    tr->flags = 0x10;
    tr->data_size = len;
    tr->data.ptr.buffer = (uintptr_t)data;
    tr->data.ptr.offsets = 0;
    tr->offsets_size = 0;
    p = (uint8_t*)(tr + 1);
    struct binder_write_read bwr;
    __builtin_memset(&bwr, 0, sizeof(bwr));
    bwr.write_size = p - wbuf; bwr.write_buffer = (uintptr_t)wbuf;
    bwr.read_size = 0; bwr.read_buffer = 0;
    int r = SYS_(SYS_ioctl, bfd, BINDER_WRITE_READ, &bwr, 0, 0, 0);
    if (r < 0) { out("write ioctl r="); outdec(r); out("\n"); return -1; }
    struct binder_transaction_data tr2;
    return wait_reply(&tr2);
}

int main(void) {
    // start servicemanager
    long pid = SYS_(SYS_fork, 0, 0, 0, 0, 0, 0);
    if (pid == 0) {
        static char* argv[] = { "/system/bin/servicemanager", 0 };
        static char* envp[] = { 0 };
        SYS_(SYS_execve, "/system/bin/servicemanager", argv, envp, 0, 0, 0);
        SYS_(SYS_exit, 111, 0, 0, 0, 0, 0);
    }
    long ts[2] = { 2, 0 };
    SYS_(SYS_nanosleep, ts, 0, 0, 0, 0, 0);
    out("sm started pid="); outdec(pid); out("\n");

    bfd = (int)SYS_(SYS_open, "/dev/binder", 2, 0, 0, 0, 0);
    out("open="); outdec(bfd); out("\n");
    if (bfd < 0) return 1;
    int ver = 0;
    int r = SYS_(SYS_ioctl, bfd, BINDER_VERSION, &ver, 0, 0, 0);
    out("version r="); outdec(r); out(" ver="); outdec(ver); out("\n");
    uint32_t mt = 0;
    SYS_(SYS_ioctl, bfd, BINDER_SET_MAX_THREADS, &mt, 0, 0, 0);
    void* vm = (void*)SYS_(SYS_mmap, 0, BINDER_MMAP_SIZE, 1, 2, bfd, 0);
    out("mmap="); outhex((uint64_t)vm); out("\n");
    if ((int64_t)vm < 0) return 2;

    // Parcel for IServiceManager::getService("manager"):
    //   strictModePolicy, workSourceUid(-1), header 'SYST',
    //   String16 iface, String16 name
    uint8_t data[256];
    __builtin_memset(data, 0, sizeof(data));
    uint8_t* d = data;
    d = put32(d, 0);
    d = put32(d, 0xffffffffu);
    d = put32(d, 0x53595354u); // 'SYST'
    const char* iface = "android.os.IServiceManager";
    int n = 0; while (iface[n]) n++;
    d = put32(d, (uint32_t)n);
    for (int i = 0; i < n; i++) { *d++ = (uint8_t)iface[i]; *d++ = 0; }
    *d++ = 0; *d++ = 0;
    while (((d - data) & 3) != 0) *d++ = 0; // String16 padding to 4 bytes
    const char* name = "manager";
    int m = 0; while (name[m]) m++;
    d = put32(d, (uint32_t)m);
    for (int i = 0; i < m; i++) { *d++ = (uint8_t)name[i]; *d++ = 0; }
    *d++ = 0; *d++ = 0;
    while (((d - data) & 3) != 0) *d++ = 0;
    size_t dlen = d - data;

    // send and read the reply
    uint8_t* p = wbuf;
    p = put32(p, BC_TRANSACTION);
    struct binder_transaction_data* tr = (struct binder_transaction_data*)p;
    __builtin_memset(tr, 0, sizeof(*tr));
    tr->target.handle = 0;
    tr->code = 1; // GET_SERVICE_TRANSACTION
    tr->flags = 0x10;
    tr->data_size = dlen;
    tr->data.ptr.buffer = (uintptr_t)data;
    p = (uint8_t*)(tr + 1);
    struct binder_write_read bwr;
    __builtin_memset(&bwr, 0, sizeof(bwr));
    bwr.write_size = p - wbuf; bwr.write_buffer = (uintptr_t)wbuf;
    bwr.read_size = 0; bwr.read_buffer = 0;
    r = SYS_(SYS_ioctl, bfd, BINDER_WRITE_READ, &bwr, 0, 0, 0);
    out("transact ioctl r="); outdec(r); out("\n");
    struct binder_transaction_data rep;
    if (wait_reply(&rep) == 0) {
        out("REPLY code="); outdec(rep.code);
        out(" data_size="); outdec(rep.data_size);
        out(" offsets="); outdec(rep.offsets_size); out("\n");
        uint32_t* pw = (uint32_t*)rep.data.ptr.buffer;
        for (size_t i = 0; i + 4 <= rep.data_size && i < 64; i += 4) {
            out(" w"); outdec(i / 4); out("="); outhex(pw[i / 4]); out("\n");
        }
        if (rep.data_size >= 4) {
            // status code: 0 = OK, then a binder handle (int32)
            out("SERVICE_HANDLE="); outdec((long)(pw[1]));
            out("\n");
        }
    } else {
        out("NO REPLY\n");
    }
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
