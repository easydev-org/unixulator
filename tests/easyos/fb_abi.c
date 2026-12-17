/* fb_abi.c — freestanding FreeBSD-ABI guest for tests/easyos-freebsd-abi.sh.
 * FreeBSD amd64 numbers: open=5 read=3 write=4 exit=1. Opens /etc/os-release
 * (served by the easyos supervisor's rootfs), reads it and writes it to stdout.
 * Built at 0x8000000000 so the easyos kernel's ELF loader accepts it. */
static long sys(long n,long a,long b,long c){
  long r; __asm__ volatile("syscall":"=a"(r):"a"(n),"D"(a),"S"(b),"d"(c):"rcx","r11","memory"); return r;
}
void _start(void){
  long fd=sys(5,(long)"/etc/os-release",0,0);
  if(fd<0){ const char*e="fb-open-fail\n"; long k=0; while(e[k])k++; sys(4,1,(long)e,k); sys(1,1,0,0); }
  char b[256]; long n=sys(3,fd,(long)b,256);
  if(n>0) sys(4,1,(long)b,n);
  else { const char*e="fb-read-empty\n"; long k=0; while(e[k])k++; sys(4,1,(long)e,k); }
  sys(1,0,0,0); for(;;){}
}
