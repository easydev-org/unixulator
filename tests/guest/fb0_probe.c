/* fb0_probe — minimal static guest test for the virtual /dev/fb0 (easyos ring 3).
 * Maps /dev/fb0, paints a pattern, writes a marker to stdout. */
#include <stdint.h>
#include <stddef.h>
static long sc3(long n,long a,long b,long c){long r;__asm__ volatile("syscall":"=a"(r):"a"(n),"D"(a),"S"(b),"d"(c):"rcx","r11","memory");return r;}
static long sc6(long n,long a,long b,long c,long d,long e,long f){long r;register long r10 __asm__("r10")=d;register long r8 __asm__("r8")=e;register long r9 __asm__("r9")=f;__asm__ volatile("syscall":"=a"(r):"a"(n),"D"(a),"S"(b),"d"(c),"r"(r10),"r"(r8),"r"(r9):"rcx","r11","memory");return r;}
static void puts_(const char*s){ long n=0; while(s[n]) n++; sc3(1, (long)1, (long)s, n); }
static void puthex(uint64_t v){ char b[19]; b[0]='0'; b[1]='x'; for(int i=0;i<16;i++){ int d=(v>>(60-4*i))&0xf; b[2+i]= d<10 ? '0'+d : 'a'+d-10; } b[18]='\n'; sc3(1,1,(long)b,19); }
static void putn(long v){ char b[24]; int n=0; if(v<0){ b[n++]='-'; v=-v; } char t[24]; int m=0; if(v==0) t[m++]='0'; while(v>0){ t[m++]='0'+v%10; v/=10; } while(m>0) b[n++]=t[--m]; b[n++]='\n'; sc3(1,1,(long)b,n); }
void fb_main(void){
  long fd = sc3(2, (long)"/dev/fb0", 2 /*O_RDWR*/, 0);
  puts_("fb0 open="); putn(fd);
  if (fd < 0) { sc3(60,1,0,0); for(;;){} }
  uint32_t var[40];
  for (int i=0;i<40;i++) var[i]=0;
  long r = sc3(16, fd, 0x4600, (long)var);
  puts_("FBIOGET_VSCREENINFO="); putn(r);
  uint32_t w = var[0], h = var[1], bpp = var[6];
  puts_("w="); putn(w); puts_("h="); putn(h); puts_("bpp="); putn(bpp);
  uint32_t fix[20];
  for (int i=0;i<20;i++) fix[i]=0;
  r = sc3(16, fd, 0x4602, (long)fix);
  puts_("FBIOGET_FSCREENINFO="); putn(r);
  puts_("line="); putn(fix[12]); puts_("smem="); putn(fix[6]);
  long len = (long)w * h * bpp / 8;
  long base = sc6(9, 0, len, 3 /*RW*/, 1 /*MAP_SHARED*/, fd, 0);
  puts_("mmap="); putn(base);
  if (base < 0) { sc3(60,2,0,0); for(;;){} }
  volatile uint32_t *px = (volatile uint32_t*)base;
  for (long i=0;i<len/4;i++) px[i] = 0xff000000u | (uint32_t)((i*2654435761u) & 0x00ffffffu);
  px[0] = 0xff123456u; px[1] = 0xffabcdefu;
  puts_("painted="); putn(len/4);
  /* read back via pread to prove the write() path also sees the zone pages */
  uint32_t rb[2] = {0,0};
  long pr = sc6(17 /*pread64*/, fd, (long)rb, 8, 0, 0, 0);
  puts_("pread64="); putn(pr); puts_("rb0="); puthex(rb[0]); puts_("rb1="); puthex(rb[1]);
  puts_("FB0_OK\n");
  sc3(60,0,0,0); for(;;){}
}

/* Kernel enters _start with rsp%16==0; SysV expects 8 at call, and the
 * compiler's movaps stack spills need 16-byte alignment. Realign then call. */
__asm__(
".global _start\n"
"_start:\n"
"  and $~15, %rsp\n"
"  call fb_main\n"
"  hlt\n"
);
