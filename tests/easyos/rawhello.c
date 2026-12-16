// freestanding Linux x86_64: write(1,"HELLO\n",6) via syscall, then exit(0)
static long sys(long n,long a,long b,long c){
  long r; __asm__ volatile("syscall":"=a"(r):"a"(n),"D"(a),"S"(b),"d"(c):"rcx","r11","memory"); return r;
}
void _start(){
  sys(1,1,(long)"HELLO\n",6);
  sys(60,0,0,0);
  for(;;);
}
