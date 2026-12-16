// guestld — FreeBSD-ABI static loader stub for unixulator.
//
// It is a *freestanding* FreeBSD-ABI ET_EXEC (no PT_INTERP, no libc), so Linux
// can execve it and unixulator runs it as `--guest freebsd`. It opens the target
// dynamic ELF + the real FreeBSD ld.so + its shared libs, maps their PT_LOADs,
// builds the initial stack + auxv with FREEBSD AT_* numbers, and jumps into the
// ld.so entry. From then on every syscall (ld.so, libc, the program) carries
// FreeBSD syscall numbers, which unixulator translates. This is the qemu-user /
// box64 "loader stub" model, with the stub speaking the guest ABI from the start.
//
// usage: guestld <guest-elf> <ld.so> [args...]
// Shared libs (NEEDED) are found under $GUEST_ROOT (default /tmp/rt/freebsd),
// mirroring the guest's DT_NEEDED names.
typedef unsigned long u64; typedef long i64;
typedef unsigned short u16; typedef unsigned int u32;

// ---- FreeBSD amd64 syscalls (the numbers unixulator's freebsd table maps) ----
#define FB_read   3
#define FB_write  4
#define FB_open   5
#define FB_close  6
#define FB_pread  475
#define FB_mmap   477
#define FB_exit   1
static i64 fb(long n,long a,long b,long c,long d,long e,long f){
    i64 r; register long r10 __asm__("r10")=d; register long r8 __asm__("r8")=e; register long r9 __asm__("r9")=f;
    __asm__ volatile("syscall":"=a"(r):"a"(n),"D"(a),"S"(b),"d"(c),"r"(r10),"r"(r8),"r"(r9):"rcx","r11","memory");
    return r;
}
static i64 R(long n,long a,long b,long c,long d,long e,long f){ return fb(n,a,b,c,d,e,f); }
static void die(const char*m){ long n=0;while(m[n])n++; R(FB_write,2,(long)m,n,0,0,0); R(FB_exit,127,0,0,0,0,0); for(;;); }
static unsigned long slen(const char*s){ unsigned long n=0;while(s[n])n++; return n; }

typedef struct { u64 type,flags,off,vaddr,paddr,filesz,memsz,align; } Phdr;
typedef struct { unsigned char e_ident[16]; u16 e_type,e_machine; u32 e_version; u64 e_entry,e_phoff,e_shoff; u32 e_flags; u16 e_ehsize,e_phentsize,e_phnum,e_shentsize,e_shnum,e_shstrndx; } Ehdr;
typedef struct { i64 tag; u64 val; } Dyn;

// FreeBSD mmap flags: PROT_READ=1 PROT_WRITE=2 PROT_EXEC=4; MAP_PRIVATE=2 MAP_ANON=0x1000 MAP_FIXED=0x10
#define FB_PROT_R 1
#define FB_PROT_W 2
#define FB_PROT_X 4
#define FB_MAP_PRIVATE 2
#define FB_MAP_FIXED   0x10
#define FB_MAP_ANON    0x1000

// Map one ELF's PT_LOADs at (bias+p_vaddr), then apply R_X86_64_RELATIVE relocs
// from PT_DYNAMIC (DT_RELA/RELASZ/RELAENT). Without this a PIE/DSO (ld.so, libc)
// has a zero GOT and faults on its first call. ET_EXEC (bias 0) needs no bias add.
static u64 load_elf(const char*path, u64 bias, u64*entry, u64*phoff, u64*phnum, u64*phent){
    long fd = R(FB_open,(long)path,0,0,0,0,0);
    if(fd<0) die("guestld: open failed\n");
    Ehdr eh; if(R(FB_pread,fd,(long)&eh,sizeof eh,0,0,0)!=(i64)sizeof eh) die("guestld: read eh\n");
    if(eh.e_ident[0]!=0x7f||eh.e_ident[1]!='E') die("guestld: not ELF\n");
    { char m[48]; int k=0; const char*pre="[re] phnum="; for(const char*q=pre;*q;q++)m[k++]=*q;
      unsigned v=eh.e_phnum; m[k++]="0123456789abcdef"[(v>>4)&15]; m[k++]="0123456789abcdef"[v&15]; m[k++]='\n';
      R(FB_write,2,(long)m,k,0,0,0); }
    u64 base=~0ull, dyn=0, dynsz=0;
    for(int i=0;i<eh.e_phnum;i++){
        Phdr ph; R(FB_pread,fd,(long)&ph,sizeof ph, eh.e_phoff+(u64)i*eh.e_phentsize,0,0);
        if(ph.type==2){ dyn=bias+ph.vaddr; dynsz=ph.memsz; }   // PT_DYNAMIC
        if(ph.type!=1) continue;
        u64 v=ph.vaddr+bias;
        if(v<base)base=v;
        (void)ph.flags; int prot=FB_PROT_R|FB_PROT_W|FB_PROT_X; /* map RWX: overlapping segments under MAP_FIXED would otherwise strip X */
        // mmap needs a PAGE-ALIGNED address; p_vaddr often isn't. Map [page_down(v),
        // page_down(v)+memsz+skew), then read the file at the page-aligned offset.
        u64 skew = v & 0xfffull;
        u64 av = v - skew;                       // page-aligned target
        u64 asz = ph.memsz + skew;
        u64 aoff = ph.off - skew;                // p_offset & 0xfff == skew for LOAD
        u64 m=R(FB_mmap, av, asz, prot, FB_MAP_PRIVATE|FB_MAP_FIXED|FB_MAP_ANON, -1, 0);
        { char hx[64]; int k=0; const char*pre="[seg] av="; for(const char*q=pre;*q;q++)hx[k++]=*q;
          for(int i=0;i<8;i++){unsigned v=(av>>(56-i*8))&0xff;hx[k++]="0123456789abcdef"[v>>4];hx[k++]="0123456789abcdef"[v&15];}
          hx[k++]=' '; hx[k++]='m'; hx[k++]='='; for(int i=0;i<8;i++){unsigned v=((u64)m>>(56-i*8))&0xff;hx[k++]="0123456789abcdef"[v>>4];hx[k++]="0123456789abcdef"[v&15];}
          hx[k++]='\n'; R(FB_write,2,(long)hx,k,0,0,0); }
        if(m!=av){ char hx[48]; int k=0; const char*pre="[g] mmap FAIL av="; for(const char*q=pre;*q;q++)hx[k++]=*q; for(int i=0;i<8;i++){unsigned v=(av>>(56-i*8))&0xff; hx[k++]="0123456789abcdef"[v>>4];hx[k++]="0123456789abcdef"[v&15];} hx[k++]='\n'; R(FB_write,2,(long)hx,k,0,0,0); die("guestld: mmap LOAD\n"); }
        if(ph.filesz) R(FB_pread,fd,(long)v,ph.filesz, ph.off,0,0);
    }
    R(FB_close,fd,0,0,0,0,0);
    // Apply RELATIVE relocations (in the now-mapped image, addresses already biased).
    if(dyn && bias){
        u64 rela=0, relasz=0, relaent=24;
        for(Dyn*d=(Dyn*)dyn; d->tag!=0; d++){
            if(d->tag==7) rela=d->val+bias;         // DT_RELA
            else if(d->tag==8) relasz=d->val;       // DT_RELASZ
            else if(d->tag==9 && d->val) relaent=d->val; // DT_RELAENT
        }
        if(rela && relasz){
            for(u64 off=0; off<relasz; off+=relaent){
                u64*e=(u64*)(rela+off);
                u64 r_offset=e[0], r_info=e[1], r_addend=e[2];
                u32 rtype=(u32)(r_info & 0xffffffff);
                if(rtype==8 /*R_X86_64_RELATIVE*/){
                    *(u64*)(r_offset+bias) = r_addend + bias;
                }
            }
        }
    }
    *entry=bias+eh.e_entry; *phoff=bias+eh.e_phoff; *phnum=eh.e_phnum; *phent=eh.e_phentsize;
    return base;
}

// Load a shared object listed in DT_NEEDED, at a fixed bias. Returns entry base.
static void load_needed(const char*dir, const char*name, u64 bias){
    char path[256]; unsigned long dl=slen(dir), nl=slen(name);
    if(dl+1+nl+1>=sizeof path) die("guestld: path too long\n");
    for(unsigned long i=0;i<dl;i++)path[i]=dir[i]; path[dl]='/';
    for(unsigned long i=0;i<nl;i++)path[dl+1+i]=name[i]; path[dl+1+nl]=0;
    u64 e,po,pn,pe; load_elf(path,bias,&e,&po,&pn,&pe);
}

int main_proto(long argc,char**argv){
    if(argc<3) die("usage: guestld <guest> <ld.so> [args..]\n");
    const char* guest=argv[1]; const char* ldso=argv[2];
    { const char*t="[g] start\n"; long n=0;while(t[n])n++; R(FB_write,2,(long)t,n,0,0,0); }
    const char* root="/tmp/rt/freebsd";
    // main executable (ET_EXEC: bias 0)
    u64 gEntry,gPh,gPn,gPe; u64 gNext; (void)gNext;
    gNext=load_elf(guest,0,&gEntry,&gPh,&gPn,&gPe);
    { const char*t="[g] guest loaded\n"; long n=0;while(t[n])n++; R(FB_write,2,(long)t,n,0,0,0); }
    // ld.so (DYN): fixed bias well above the exe
    u64 ldBias=0x40000000ull,ldEntry,ldPh,ldPn,ldPe;
    load_elf(ldso,ldBias,&ldEntry,&ldPh,&ldPn,&ldPe);
    { const char*t="[g] ldso loaded\n"; long n=0;while(t[n])n++; R(FB_write,2,(long)t,n,0,0,0); }
    // Preload NEEDED shared libs of the guest into the ld.so's search set by mapping
    // them (the real ld.so resolves symbols itself, but we must have them mapped).
    // For the demo we map libshim.so (our shim libc) at a fixed bias.
    load_needed(root,"libshim.so",0x50000000ull);
    { const char*t="[g] shim loaded, jmp ld.so\n"; long n=0;while(t[n])n++; R(FB_write,2,(long)t,n,0,0,0); }
    // Verify ld.so entry page is mapped + readable: print first bytes at ldEntry.
    { char hx[48]; int k=0; const char*pre="[g] ldEntry="; for(const char*q=pre;*q;q++)hx[k++]=*q;
      for(int i=0;i<8;i++){unsigned v=(ldEntry>>(56-i*8))&0xff;hx[k++]="0123456789abcdef"[v>>4];hx[k++]="0123456789abcdef"[v&15];}
      hx[k++]='\n'; R(FB_write,2,(long)hx,k,0,0,0); }
    { unsigned char b0=*(volatile unsigned char*)ldEntry; char m[24]; int k=0;
      const char*pre="[g] byte0="; for(const char*q=pre;*q;q++)m[k++]=*q;
      m[k++]="0123456789abcdef"[b0>>4]; m[k++]="0123456789abcdef"[b0&15]; m[k++]='\n';
      R(FB_write,2,(long)m,k,0,0,0); }
    // Build initial stack with FreeBSD auxv numbers.
    u64 stk=R(FB_mmap,0,0x40000, FB_PROT_R|FB_PROT_W, FB_MAP_PRIVATE|FB_MAP_ANON, -1,0)+0x40000;
    int nargs=argc-2;
    u64 argp[64]; int na=nargs>60?60:nargs;
    u64 strcur=stk-512;
    for(int i=0;i<na;i++){ const char*s=argv[2+i]; unsigned long n=slen(s)+1; strcur-=n; for(unsigned long k=0;k<n;k++)((char*)strcur)[k]=s[k]; argp[i]=strcur; }
    u64 p=strcur&~15ull;
    // FreeBSD auxv type numbers: AT_PHDR=3 AT_PHENT=4 AT_PHNUM=5 AT_PAGESZ=6 AT_BASE=7
    // AT_ENTRY=9 AT_HWCAP=25 AT_CLKTCK=17
    u64 aux[][2]={{3,gPh},{4,gPe},{5,gPn},{6,4096},{7,ldBias},{9,gEntry},{25,0},{17,100},{0,0}};
    int naux=sizeof(aux)/sizeof(aux[0]);
    u64 words=naux*2+1+na+1+1;
    u64*q=(u64*)(p-words*8); u64*w=q;
    *w++=(u64)na; for(int i=0;i<na;i++)*w++=argp[i]; *w++=0; *w++=0;
    for(int i=0;i<naux;i++){*w++=aux[i][0];*w++=aux[i][1];}
    // FreeBSD ld.so entry expects %rdi = initial stack pointer (argc), %rsp set.
    // FreeBSD entry: %rdi = argc pointer, %rsp = 8 (mod 16) (crt/ld.so assume it).
    __asm__ volatile("lea -8(%0),%%rsp\n mov %0,%%rdi\n xor %%rbp,%%rbp\n jmp *%1\n"::"r"(q),"r"(ldEntry):"memory");
    __builtin_unreachable();
}

__asm__(
".globl _start\n"
"_start:\n"
"  xor %rbp,%rbp\n"
"  mov %rdi,%rax\n"        // unixulator sets rdi=argc pointer for foreign guests
"  test %rax,%rax\n"
"  jnz 1f\n"
"  mov %rsp,%rax\n"        // native Linux: argc at rsp
"1: mov (%rax),%rdi\n"     // argc
"  lea 8(%rax),%rsi\n"     // argv
"  and $-16,%rsp\n"
"  call main_proto\n"
"  mov %eax,%edi\n"
"  mov $1,%eax\n"          // FreeBSD exit=1
"  syscall\n");
