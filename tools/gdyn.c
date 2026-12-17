// gdyn — loader stub that boots a REAL dynamically-linked program of a foreign OS
// (FreeBSD/NetBSD/…) under unixulator: it maps the main PIE executable, the OS's real
// ld.so, and the executable's DT_NEEDED libs (libc etc.) at chosen biases, applies
// R_X86_64_RELATIVE relocations, builds the guest's initial stack + auxv with the
// guest's AT_* numbers, and jumps into ld.so. ld.so then does full symbol resolution
// itself and calls the program's entry. From that point every syscall (ld.so, libc,
// program) carries the guest's numbers and unixulator translates them.
//
// This is a freestanding ET_EXEC built with the GUEST's syscall numbers, run as
//   unixulator --translate --guest <os> gdyn <prog> <guestroot> [args...]
// where <guestroot> is the rootfs prefix (so DT_NEEDED paths resolve under it).
//
// Compile per guest with -DG_* syscall numbers + -DG_ROOT for the default root.
typedef unsigned long u64; typedef long i64; typedef unsigned short u16; typedef unsigned int u32; typedef unsigned char u8;

#ifndef G_OPEN
#define G_OPEN 5
#endif
#ifndef G_CLOSE
#define G_CLOSE 6
#endif
#ifndef G_PREAD
#define G_PREAD 475
#endif
#ifndef G_MMAP
#define G_MMAP 477
#endif
#ifndef G_WRITE
#define G_WRITE 4
#endif
#ifndef G_EXIT
#define G_EXIT 1
#endif
#ifndef G_MAPANON
#define G_MAPANON 0x1002
#endif
#ifndef G_PBIAS
#define G_PBIAS 0x10000000ull
#endif
#ifndef G_LBIAS
#define G_LBIAS 0x40000000ull
#endif
#ifndef G_LINUX_AUXV
#define G_LINUX_AUXV 0
#endif

static i64 sc(long n,long a,long b,long c,long d,long e,long f){
    i64 r; register long r10 __asm__("r10")=d; register long r8 __asm__("r8")=e; register long r9 __asm__("r9")=f;
    __asm__ volatile("syscall":"=a"(r):"a"(n),"D"(a),"S"(b),"d"(c),"r"(r10),"r"(r8),"r"(r9):"rcx","r11","memory");
    return r;
}
static void put2(const char*s){long n=0;while(s[n])n++; sc(G_WRITE,2,(long)s,n,0,0,0);}
static void die(const char*m){ put2(m); sc(G_EXIT,127,0,0,0,0,0); for(;;); }
static unsigned long slen(const char*s){unsigned long n=0;while(s[n])n++;return n;}

typedef struct { u32 type,flags; u64 off,vaddr,paddr,filesz,memsz,align; } Phdr;
typedef struct { unsigned char e_ident[16]; u16 e_type,e_machine; u32 e_version; u64 e_entry,e_phoff,e_shoff; u32 e_flags; u16 e_ehsize,e_phentsize,e_phnum,e_shentsize,e_shnum,e_shstrndx; } Ehdr;
typedef struct { i64 tag; u64 val; } Dyn;
typedef struct { u64 r_offset, r_info; i64 r_addend; } Rela;

// Readelf of a lazily-opened file, spanning head+phdrs (we pread on demand).
static long gfd;
static u64 map_elf(const char*path, u64 bias, u64*entry, u64*base_out, u64*phnum_out, u64*phent_out){
    gfd = sc(G_OPEN,(long)path,0,0,0,0,0);
    if(gfd<0){ put2("gdyn: open fail: "); put2(path); put2("\n"); return 0; }
    Ehdr eh; if(sc(G_PREAD,gfd,(long)&eh,sizeof eh,0,0,0)!=(i64)sizeof eh) die("gdyn: eh\n");
    if(eh.e_ident[0]!=0x7f){ die("gdyn: not elf\n"); }
    u64 dyn=0;
    for(int i=0;i<eh.e_phnum;i++){
        Phdr ph; sc(G_PREAD,gfd,(long)&ph,sizeof ph, eh.e_phoff+(u64)i*eh.e_phentsize,0,0);
        if(ph.type==2) dyn=bias+ph.vaddr;
        if(ph.type!=1) continue;
        u64 skew=ph.vaddr & 0xfffull, av=ph.vaddr-skew+bias, asz=ph.memsz+skew;
        int prot=7;
        u64 m=sc(G_MMAP,av,asz,prot,G_MAPANON | 0x10,-1,0);
        if(m!=av){ put2("gdyn: mmap LOAD fail\n"); die(""); }
        if(ph.filesz) sc(G_PREAD,gfd,(long)(ph.vaddr+bias),ph.filesz, ph.off,0,0);
    }
    *base_out=eh.e_phoff+bias; // AT_PHDR = bias + e_phoff
    if(dyn){
        u64 rela=0, relasz=0, relaent=24;
        for(Dyn*d=(Dyn*)dyn; d->tag!=0; d++){ if(d->tag==7) rela=d->val+bias; else if(d->tag==8) relasz=d->val; else if(d->tag==9&&d->val) relaent=d->val; }
        if(rela&&relasz){ for(u64 off=0; off<relasz; off+=relaent){
            Rela*r=(Rela*)(rela+off); u32 t=(u32)(r->r_info&0xffffffff);
            if(t==8) *(u64*)(r->r_offset+bias)=r->r_addend+bias;
        } }
    }
    *entry=bias+eh.e_entry;
    if(phnum_out)*phnum_out=eh.e_phnum;
    if(phent_out)*phent_out=eh.e_phentsize;
    return eh.e_phoff+bias;
}

static char rootbuf[256];
static void set_root(const char*s){ unsigned long n=slen(s); if(n>250)n=250; for(unsigned long i=0;i<n;i++)rootbuf[i]=s[i]; rootbuf[n]=0; }
static void join(char*out, const char*name){
    int k=0; for(int i=0;rootbuf[i]&&k<250;i++)out[k++]=rootbuf[i];
    if(name[0]!='/'){ out[k++]='/'; }
    for(int i=0;name[i]&&k<250;i++)out[k++]=name[i];
    out[k]=0;
}

int main_proto(long argc, char**argv){
    { char b[20];int k=0;const char*q0="argc=";for(const char*q=q0;*q;q++)b[k++]=*q;
      unsigned v=(unsigned)argc; b[k++]="0123456789abcdef"[(v/10)%10];b[k++]="0123456789abcdef"[v%10];b[k++]=(char)10; sc(G_WRITE,2,(long)b,k,0,0,0);}
    if(argc<3) die("usage: gdyn <prog> <root> [loaderso] [args..]\n");
    const char* prog=argv[1]; const char* root=argv[2];
    const char* ldso = argc>=4 ? argv[3] : "/libexec/ld-elf.so.1";
    set_root(root);
    // main PIE at a modest bias.
    u64 pbias=G_PBIAS; u64 pentry,pbase,p_phnum=0,p_phent=56;
    put2("gdyn: mapping prog...\n");
    map_elf(prog, pbias, &pentry, &pbase, &p_phnum, &p_phent);
    put2("gdyn: prog mapped\n");
    // ld.so (DYN) at its own bias.
    char ldpath[260]; join(ldpath, ldso);
    u64 lbias=G_LBIAS; u64 lentry,lbase,ld_pn=0,ld_pe=0;
    put2("gdyn: mapping ldso...\n");
    map_elf(ldpath, lbias, &lentry, &lbase, &ld_pn, &ld_pe);
    put2("gdyn: ldso mapped\n");
    put2("gdyn: mapped prog+ldso, jumping to ld.so\n");
    // Minimal stack: argv = [prog, args...], auxv with FreeBSD AT_* incl AT_PHDR (prog).
    u64 stk=sc(G_MMAP,0,0x80000,3,G_MAPANON,-1,0)+0x80000;
    int na=argc-4; if(na<0)na=0; if(na>60)na=60;  // skip gdyn,prog,root,ldso
    u64 ap[64]; u64 cur=stk-1024;
    { unsigned long n=slen(prog)+1; cur-=n; for(unsigned long k=0;k<n;k++)((char*)cur)[k]=prog[k]; ap[0]=cur; }
    for(int i=0;i<na;i++){ const char*s=argv[4+i]; unsigned long n=slen(s)+1; cur-=n; for(unsigned long k=0;k<n;k++)((char*)cur)[k]=s[k]; ap[1+i]=cur; }
    u64 p=cur&~15ull;
    // FreeBSD auxv (full set ld.so's rtld bootstrap expects):
    //  AT_PHDR=3 PHENT=4 PHNUM=5 PAGESZ=6 BASE=7 FLAGS=8 ENTRY=9
    //  AT_CANARY=16 CANARYLEN=17 OSRELDATE=18 NCPUS=19 PAGESIZES=20 PAGESIZESLEN=21
    //  AT_HWCAP=25 HWCAP2=26 ARGC=28 ARGV=29
    // rtld reads AT_PAGESIZES (a pointer to an array of page sizes) to size its
    // init; without it esi=0 -> idiv crash. Provide a one-entry pagesizes array.
    u64 pagesizes[2] = { 4096, 0 };
    u64 canary[2] = { 0x243f6a8885a308d3ull, 0 }; // 16-byte SSP canary, arbitrary
#if G_LINUX_AUXV
    // Linux auxv (glibc ld.so): PHDR/PHENT/PHNUM/PAGESZ/BASE/FLAGS/ENTRY, UID/EUID/
    // GID/EGID, PLATFORM, HWCAP, CLKTCK, SECURE, RANDOM, EXECFN.
    static const char plat[] = "x86_64";
    u64 randb[2] = { 0x243f6a8885a308d3ull, 0x13198a2e03707344ull };
    u64 A[][2]={
        {3,pbase},{4,p_phent},{5,p_phnum},{6,4096},{7,lbias},{8,0},{9,pentry},
        {11,0},{12,0},{13,0},{14,0},
        {15,(u64)plat},{16,0},{17,100},{23,0},
        {25,(u64)randb},
        {31,(u64)ap[0]},
        {0,0}
    };
#else
    u64 A[][2]={
        {3,pbase},{4,p_phent},{5,p_phnum},{6,4096},{7,lbias},{9,pentry},
        {16,(u64)canary},{17,16},
        {18,1400000},          // AT_OSRELDATE (14.0-ish)
        {19,1},                // AT_NCPUS
        {20,(u64)pagesizes},{21,1},
        {25,0},{26,0},
        {0,0}
    };
#endif
    int naux=sizeof(A)/sizeof(A[0]);
    u64 tot=naux*2 + (1+na)+1+1+1; // auxv + argc+argv + null + envnull + argc
    u64*q=(u64*)(p - tot*8); u64*w=q;
    *w++=(u64)(1+na); for(int i=0;i<1+na;i++)*w++=ap[i]; *w++=0; *w++=0;
    for(int i=0;i<naux;i++){*w++=A[i][0];*w++=A[i][1];}
#if G_LINUX_AUXV
    // Linux entry convention for ld.so: rsp points AT argc, rdx = rtld_fini (0),
    // rdi = 0. (FreeBSD passes argc via rdi and rsp below it.)
    __asm__ volatile("mov %0,%%rsp\n xor %%rdi,%%rdi\n xor %%rdx,%%rdx\n xor %%rbp,%%rbp\n jmp *%1\n"::"r"(q),"r"(lentry):"memory");
#else
    __asm__ volatile("lea -8(%0),%%rsp\n mov %0,%%rdi\n xor %%rbp,%%rbp\n jmp *%1\n"::"r"(q),"r"(lentry):"memory");
#endif
    __builtin_unreachable();
}
__asm__(".globl _start\n_start:\n xor %rbp,%rbp\n mov %rdi,%rax\n test %rax,%rax\n jnz 1f\n mov %rsp,%rax\n1: mov (%rax),%rdi\n lea 8(%rax),%rsi\n and $-16,%rsp\n call main_proto\n mov %eax,%edi\n mov $1,%eax\n syscall\n");
