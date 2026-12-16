// guestld2 — self-contained loader for a *dynamic* (libc-linked) foreign Go binary
// that unixulator runs as `--guest <os>`. Unlike the earlier guestld (which mapped
// a real ld.so), this one does the dynamic linking itself against a built-in shim
// libc, because the target Go binaries are ET_EXEC with only R_X86_64_JUMP_SLOT
// relocs (a fixed-base executable that just needs its 40-odd libc symbols bound).
//
// It is a freestanding ET_EXEC built with the GUEST's syscall numbers, so:
//   unixulator --translate --guest <os> guestld2 <go-elf> <args...>
// runs guestld2 (its open/mmap/pread syscalls translated), which loads the Go
// binary's PT_LOADs at their fixed vaddr, binds each JUMP_SLOT to the matching
// built-in shim function, installs a TLS block for %fs (%fs-8 holds g), and jumps
// to the Go entry. From then on the whole Go runtime's syscalls are the guest's
// numbers and unixulator translates them.
//
// The shim syscall numbers are selected at compile time per --guest:
//   -DG_WRITE=4 -DG_READ=3 -DG_OPEN=5 -DG_CLOSE=6 -DG_MMAP=477 -DG_PREAD=475 ...
// (openbsd shown; adjust for solaris/illumos via -D).
typedef unsigned long u64; typedef long i64;
typedef unsigned short u16; typedef unsigned int u32; typedef unsigned char u8;

#ifndef G_WRITE
#define G_WRITE 4
#endif
#ifndef G_READ
#define G_READ 3
#endif
#ifndef G_OPEN
#define G_OPEN 5
#endif
#ifndef G_CLOSE
#define G_CLOSE 6
#endif
#ifndef G_MMAP
#define G_MMAP 477
#endif
#ifndef G_PREAD
#define G_PREAD 475
#endif
#ifndef G_EXIT
#define G_EXIT 1
#endif
#ifndef G_MAP_ANON
#define G_MAP_ANON 0x1002
#endif
#ifndef G_MAP_PRIV
#define G_MAP_PRIV 0x2
#endif
#ifndef G_MAP_FIXED
#define G_MAP_FIXED 0x10
#endif
#ifndef G_CLOCK
#define G_CLOCK 87
#endif
#ifndef G_FSTAT
#define G_FSTAT 189
#endif

static i64 sc(long n,long a,long b,long c,long d,long e,long f){
    i64 r; register long r10 __asm__("r10")=d; register long r8 __asm__("r8")=e; register long r9 __asm__("r9")=f;
    __asm__ volatile("syscall":"=a"(r):"a"(n),"D"(a),"S"(b),"d"(c),"r"(r10),"r"(r8),"r"(r9):"rcx","r11","memory");
    return r;
}
static void put(const char*s){long n=0;while(s[n])n++; sc(G_WRITE,2,(long)s,n,0,0,0);}
static void die(const char*m){ put(m); sc(G_EXIT,127,0,0,0,0,0); for(;;); }

typedef struct { u32 type,flags; u64 off,vaddr,paddr,filesz,memsz,align; } Phdr;
typedef struct { unsigned char e_ident[16]; u16 e_type,e_machine; u32 e_version; u64 e_entry,e_phoff,e_shoff; u32 e_flags; u16 e_ehsize,e_phentsize,e_phnum,e_shentsize,e_shnum,e_shstrndx; } Ehdr;
typedef struct { i64 tag; u64 val; } Dyn;
typedef struct { u64 r_offset, r_info; i64 r_addend; } Rela;
typedef struct { u32 st_name; u8 st_info,st_other; u16 st_shndx; u64 st_value,st_size; } Sym;

// ---- built-in shim libc (guest syscall numbers fixed at compile time) --------
static char tlsblk[16384];
static int g_errno;
static long sh_write(int fd,const void*b,unsigned long n){ long r=sc(G_WRITE,fd,(long)b,(long)n,0,0,0); return r; }
static long sh_read(int fd,void*b,unsigned long n){ return sc(G_READ,fd,(long)b,(long)n,0,0,0); }
static int  sh_open(const char*p,int fl,int m){ return sc(G_OPEN,(long)p,fl,m,0,0,0); }
static int  sh_close(int fd){ return sc(G_CLOSE,fd,0,0,0,0,0); }
static void sh_exit(int c){ sc(G_EXIT,c,0,0,0,0,0); for(;;); }
static void sh__exit(int c){ sh_exit(c); }
static int  sh_getpid(void){ return 0; }
static int  sh_getthrid(void){ return 0; }
static void*sh_mmap(void*a,unsigned long l,int p,int f,int fd,long o){ return (void*)sc(G_MMAP,(long)a,l,p,f,fd,o); }
static int  sh_munmap(void*a,unsigned long l){ return (int)sc(117,(long)a,l,0,0,0,0); }
static int  sh_madvise(void*a,unsigned long l,int adv){ return (int)sc(230,(long)a,l,adv,0,0,0); }
static int  sh_sched_yield(void){ return 0; }
static int  sh_clock_gettime(int id,void*tp){ return (int)sc(G_CLOCK,(long)id,(long)tp,0,0,0,0); }
static int* sh_errno(void){ return &g_errno; }
static int* sh___errno(void){ return &g_errno; }
static int  sh_issetugid(void){ return 0; }
static int  sh_kill(int p,int s){ return 0; }
static int  sh_thrkillsig(int a,int b,int c){ return 0; }
static int  sh_kqueue(void){ return -1; }
static int  sh_kevent(int a,const void*b,int c,void*d,int e,const void*f){ return 0; }
static int  sh_fcntl(int fd,int cmd,long a){ return 0; }
static int  sh_sigaction(int a,const void*b,void*c){ return 0; }
static int  sh_sigaltstack(const void*a,void*b){ return 0; }
static int  sh_sigprocmask(int a,const void*b,void*c){ return 0; }
static int  sh_sysctl(const unsigned*a,unsigned b,void*c,unsigned long*d,const void*e,unsigned long f){
    if(b>=2 && a[0]==6){ // CTL_HW
        int v = (a[1]==7)?4096 : 1; // HW_PAGESIZE=7 -> 4096; NCPU/NCPUONLINE -> 1
        if(c && d && *d>=4){ *(int*)c=v; *d=4; return 0; }
    }
    if(d)*d=0; return -1;
}
static int  sh_getrlimit(int a,void*b){ return -1; }
static int  sh_setrlimit(int a,const void*b){ return 0; }
static int  sh_fstat(int fd,void*s){ return -1; }
static int  sh_fstatat(int fd,const char*p,void*s,int f){ return -1; }
static int  sh_stat(const char*p,void*s){ return -1; }
static int  sh_lstat(const char*p,void*s){ return -1; }
static long sh_lseek(int fd,long o,int w){ return -1; }
static int  sh_dup3(int a,int b,int c){ return -1; }
static int  sh_pipe2(int*f,int fl){ return -1; }
static char*sh_getcwd(char*b,unsigned long n){ if(n)b[0]='/',b[1]=0; return b; }
static long sh_getdents(int fd,void*b,unsigned long n){ return 0; }
static int  sh_execve(const char*p,char*const a[],char*const e[]){ return -1; }
static void sh_thrkillsig2(void){}
static int  sh_pthread_attr_init(void*a){ return 0; }
static int  sh_pthread_attr_destroy(void*a){ return 0; }
static int  sh_pthread_attr_getstacksize(void*a,unsigned long*s){ *s=1<<20; return 0; }
static int  sh_pthread_attr_setdetachstate(void*a,int d){ return 0; }
static int  sh_pthread_sigmask(int a,const void*b,void*c){ return 0; }
static int  sh___thrsleep(const void*i,int c,const void*t,void*l,int*s){ return 0; }
static int  sh___thrwakeup(const void*i,int n){ return 0; }
static void sh_usleep(unsigned u){ (void)u; }
// pthread_create: clone the current address space onto a fresh stack. The child
// starts at fn(arg). This is enough for the Go runtime's first extra M.
#ifdef G_PTHREAD4
// illumos/solaris: pthread_create(thread*, attr*, fn, arg) — 4 args.
static int sh_pthread_create(void*thread, void*attr, void*(*fn)(void*), void*arg){
    (void)thread; (void)attr;
    u64 entry=(u64)fn, mp=(u64)arg;
    long stk=sc(G_MMAP,0,0x100000,3,G_MAP_ANON,-1,0);
    if(stk<0) return 11;
    long stktop=stk+0x100000-64;
    long tls=sc(G_MMAP,0,0x10000,3,G_MAP_ANON,-1,0);
    long fsb=tls<0?0:(tls+0x8000);
    sc(0x1001,(long)entry,(long)mp,stktop,fsb,0,0);
    return 0;
}
#else
// openbsd: pthread_create(attr, fn, arg); real entry/arg via rdx/rcx quirks.
static int sh_pthread_create(void*attr, void*(*fn)(void*), void*arg){
    (void)attr;
    u64 entry=(u64)arg; u64 mp=0; __asm__ volatile("mov %%rcx,%0":"=r"(mp));
    if(!(entry>=0x400000&&entry<0x500000)){ u64 t=entry; entry=(u64)fn; fn=(void*)t; (void)fn; }
    long stk=sc(G_MMAP,0,0x100000,3,G_MAP_ANON,-1,0);
    if(stk<0) return 11;
    long stktop=stk+0x100000-64;
    long tls=sc(G_MMAP,0,0x10000,3,G_MAP_ANON,-1,0);
    long fsb=tls<0?0:(tls+0x8000);
    sc(0x1001,(long)entry,(long)mp,stktop,fsb,0,0);
    return 0;
}
#endif


// illumos extra libc symbols the Go runtime references (event ports, semaphores,
// rctl, misc). Stubs so the GOT isn't a null pointer; the simple programs here
// don't exercise them deeply.
static int sh_pthread_self(void){ return 0; }
static int sh_pthread_kill(void*a,int sig){ return 0; }
static int sh_pthread_attr_getstack(void*a,void**b,unsigned long*c){ if(b)*b=0; if(c)*c=0; return 0; }
static int sh_pthread_attr_setstack(void*a,void*b,unsigned long c){ return 0; }
static int sh_raise(int sig){ return 0; }
static int sh_port_create(unsigned a,unsigned b){ return -1; }
static int sh_port_associate(int a,int b,void*c,int d){ return -1; }
static int sh_port_dissociate(int a,int b){ return -1; }
static int sh_port_alert(int a,void*b,int c){ return 1; }
static int sh_port_getn(int a,void*b,int c,void*d,unsigned*e){ return -1; }
// Real counting semaphore over Linux futex (illumos Go parks Ms with sem_wait/
// sem_post via libc). The sem_t's first int is the counter.
static int sh_sem_init(void*a,int b,unsigned c){ (void)b;(void)c; if(a)*(volatile int*)a=0; return 0; }
static int sh_sem_post(void*a){ if(!a)return -1; __sync_fetch_and_add((volatile int*)a,1);
    sc(202,(long)a,0x81L,1L,0,0,0); return 0; }
static int sh_sem_wait(void*a){ if(!a)return -1;
    for(;;){ int v=*(volatile int*)a; if(v>0){ if(__sync_bool_compare_and_swap((volatile int*)a,v,v-1)) return 0; continue; }
      sc(202,(long)a,0x80L,0L,0,0,0); } }
static int sh_sem_reltimedwait_np(void*a,void*b){ (void)b; return sh_sem_wait(a); }
static long sh_sysconf(int n){ if(n==11) return 4096; /*illumos _SC_PAGESIZE=0xb*/ return 1; }
static int sh_uname(void*b){ return 0; }
static int sh_accept4(int a,void*b,void*c,int d){ return -1; }
static int sh_xnet_socket(int a,int b,int c){ return -1; }
static int sh_getrctl(const char*a,int b,void*c,unsigned long*d){ return -1; }
static int sh_rctlblk_get_local_action(void*a,int*b){ if(b)*b=0; return -1; }
static int sh_rctlblk_get_local_flags(void*a,unsigned*b){ if(b)*b=0; return 0; }
static long sh_rctlblk_get_value(void*a){ return 0; }
static long sh_rctlblk_size(void){ return 0; }
static void* sh_malloc(unsigned long n){ return (void*)sc(G_MMAP,0,(n+4095)&~4095ul,3,G_MAP_ANON,-1,0); }

struct syment { const char*name; void*fn; };
static const struct syment symtab[] = {
    {"write",(void*)sh_write},{"read",(void*)sh_read},{"open",(void*)sh_open},{"close",(void*)sh_close},
    {"exit",(void*)sh_exit},{"_exit",(void*)sh__exit},{"getpid",(void*)sh_getpid},{"getthrid",(void*)sh_getthrid},
    {"mmap",(void*)sh_mmap},{"munmap",(void*)sh_munmap},{"madvise",(void*)sh_madvise},{"sched_yield",(void*)sh_sched_yield},
    {"clock_gettime",(void*)sh_clock_gettime},{"__errno",(void*)sh_errno},{"___errno",(void*)sh___errno},
    {"issetugid",(void*)sh_issetugid},{"kill",(void*)sh_kill},{"thrkill",(void*)sh_thrkillsig},
    {"kqueue",(void*)sh_kqueue},{"kevent",(void*)sh_kevent},{"fcntl",(void*)sh_fcntl},
    {"sigaction",(void*)sh_sigaction},{"sigaltstack",(void*)sh_sigaltstack},{"sigprocmask",(void*)sh_sigprocmask},
    {"sysctl",(void*)sh_sysctl},{"getrlimit",(void*)sh_getrlimit},{"setrlimit",(void*)sh_setrlimit},
    {"fstat",(void*)sh_fstat},{"fstatat",(void*)sh_fstatat},{"stat",(void*)sh_stat},{"lstat",(void*)sh_lstat},
    {"lseek",(void*)sh_lseek},{"dup3",(void*)sh_dup3},{"pipe2",(void*)sh_pipe2},{"getcwd",(void*)sh_getcwd},
    {"getdents",(void*)sh_getdents},{"execve",(void*)sh_execve},
    {"pthread_attr_init",(void*)sh_pthread_attr_init},{"pthread_attr_destroy",(void*)sh_pthread_attr_destroy},
    {"pthread_attr_getstacksize",(void*)sh_pthread_attr_getstacksize},{"pthread_attr_setdetachstate",(void*)sh_pthread_attr_setdetachstate},
    {"pthread_sigmask",(void*)sh_pthread_sigmask},{"pthread_create",(void*)sh_pthread_create},
    {"__thrsleep",(void*)sh___thrsleep},{"__thrwakeup",(void*)sh___thrwakeup},{"usleep",(void*)sh_usleep},
    {"pthread_self",(void*)sh_pthread_self},{"pthread_kill",(void*)sh_pthread_kill},
    {"pthread_attr_getstack",(void*)sh_pthread_attr_getstack},{"pthread_attr_setstack",(void*)sh_pthread_attr_setstack},
    {"raise",(void*)sh_raise},{"port_create",(void*)sh_port_create},{"port_associate",(void*)sh_port_associate},
    {"port_dissociate",(void*)sh_port_dissociate},{"port_alert",(void*)sh_port_alert},{"port_getn",(void*)sh_port_getn},
    {"sem_init",(void*)sh_sem_init},{"sem_post",(void*)sh_sem_post},{"sem_wait",(void*)sh_sem_wait},
    {"sem_reltimedwait_np",(void*)sh_sem_reltimedwait_np},{"sysconf",(void*)sh_sysconf},{"uname",(void*)sh_uname},
    {"accept4",(void*)sh_accept4},{"__xnet_socket",(void*)sh_xnet_socket},{"getrctl",(void*)sh_getrctl},
    {"rctlblk_get_local_action",(void*)sh_rctlblk_get_local_action},{"rctlblk_get_local_flags",(void*)sh_rctlblk_get_local_flags},
    {"rctlblk_get_value",(void*)sh_rctlblk_get_value},{"rctlblk_size",(void*)sh_rctlblk_size},{"malloc",(void*)sh_malloc},
    {0,0}
};

static int streq(const char*a,const char*b){ while(*a&&*a==*b){a++;b++;} return *a==*b; }
static void* find_sym(const char*name){
    for(int i=0;symtab[i].name;i++) if(streq(symtab[i].name,name)) return symtab[i].fn;
    return 0;
}

int main_proto(long argc,char**argv){
    if(argc<2) die("usage: guestld2 <go-elf> [args..]\n");
    const char* path=argv[1];
    int fd=sc(G_OPEN,(long)path,0,0,0,0,0);
    if(fd<0) die("guestld2: open\n");
    Ehdr eh; long pr=sc(G_PREAD,fd,(long)&eh,sizeof eh,0,0,0);
    if(pr!=(i64)sizeof eh) die("guestld2: eh\n");
    // Map PT_LOADs at fixed vaddr (page-aligned) + find PT_DYNAMIC.
    u64 dyn=0, dynsz=0;
    for(int i=0;i<eh.e_phnum;i++){
        Phdr ph; sc(G_PREAD,fd,(long)&ph,sizeof ph, eh.e_phoff+(u64)i*eh.e_phentsize,0,0);
        if(ph.type==2){ dyn=ph.vaddr; dynsz=ph.memsz; }
        if(ph.type!=1) continue;
        u64 skew=ph.vaddr & 0xfffull, av=ph.vaddr-skew, asz=ph.memsz+skew;
        int prot=7; // RWX (overlapping segments under FIXED would strip X)
        u64 m=sc(G_MMAP, av, asz, prot, (G_MAP_PRIV|G_MAP_FIXED), -1, 0);
        if(m!=av) die("guestld2: mmap LOAD\n");
        if(ph.filesz) sc(G_PREAD,fd,(long)ph.vaddr,ph.filesz, ph.off,0,0);
    }
    sc(G_CLOSE,fd,0,0,0,0,0);
    (void)dynsz;
    // Resolve dynamic JUMP_SLOT relocs against the shim.
    if(dyn){
        u64 symtab_a=0,strtab_a=0,jmprel=0,pltrelsz=0;
        for(Dyn*d=(Dyn*)dyn; d->tag!=0; d++){
            if(d->tag==6) symtab_a=d->val;         // DT_SYMTAB
            else if(d->tag==5) strtab_a=d->val;    // DT_STRTAB
            else if(d->tag==23) jmprel=d->val;     // DT_JMPREL
            else if(d->tag==2) pltrelsz=d->val;    // DT_PLTRELSZ
        }
        if(jmprel && symtab_a && strtab_a){
            for(u64 off=0; off<pltrelsz; off+=24){
                Rela*rel=(Rela*)(jmprel+off);
                u32 symidx=(u32)(rel->r_info>>32);
                Sym*sym=&((Sym*)symtab_a)[symidx];
                const char*name=(const char*)(strtab_a+sym->st_name);
                void*fn=find_sym(name);
                if(fn) *(u64*)(rel->r_offset)= (u64)fn;

            }
        }
    }
    // TLS: point %fs into tlsblk (centered) so %fs-8 (Go's g slot) is writable.
    u64 fsb=((u64)tlsblk & ~0xffffUL) + 0x8000;
    sc(0x1000 /*unixulator SETFS_PRIV*/, fsb, 0,0,0,0,0);
    // Build a minimal FreeBSD/OpenBSD-style stack and jump to the Go entry.
    u64 stk=sc(G_MMAP,0,0x40000,3,G_MAP_ANON, -1,0)+0x40000;
    // argv[0]=guestld2, argv[1]=go-elf, argv[2..]=the program's own args.
    int nargs=argc-2; if(nargs<0)nargs=0; u64 ap[64]; int na=nargs>60?60:nargs;
    u64 cur=stk-512;
    for(int i=0;i<na;i++){ const char*s=argv[2+i]; unsigned long n=0;while(s[n])n++; n++; cur-=n; for(unsigned long k=0;k<n;k++)((char*)cur)[k]=s[k]; ap[i]=cur; }
    // argv[0] = program name (go-elf path); then the real args. Go's os.Args[0] is
    // argv[0], so os.Args[1:] == the program's arguments.
    { const char*g=path; unsigned long n=0;while(g[n])n++; n++; cur-=n; for(unsigned long k=0;k<n;k++)((char*)cur)[k]=g[k]; }
    u64 p=cur&~15ull;
    u64* q=(u64*)(p-(2+(na+1)+2)*8); u64*w=q;
    *w++=(u64)(na+1); *w++=(u64)cur; for(int i=0;i<na;i++)*w++=ap[i]; *w++=0; *w++=0; *w++=0; *w++=0;
    u64 entry=eh.e_entry;
    // OpenBSD rt0 reads argc from (%rsp) (standard SysV); set rsp=q. Also set
    // %rdi=q for guests whose crt prefers the FreeBSD argc-in-rdi convention.
    __asm__ volatile("mov %0,%%rsp\n mov %0,%%rdi\n xor %%rbp,%%rbp\n jmp *%1\n"::"r"(q),"r"(entry):"memory");
    __builtin_unreachable();
}

__asm__(
".globl _start\n_start:\n"
"  xor %rbp,%rbp\n"
"  mov %rdi,%rax\n test %rax,%rax\n jnz 1f\n mov %rsp,%rax\n"
"1: mov (%rax),%rdi\n lea 8(%rax),%rsi\n and $-16,%rsp\n call main_proto\n"
"  mov %eax,%edi\n mov $1,%eax\n syscall\n");
