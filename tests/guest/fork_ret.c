#include <stdio.h>
#include <unistd.h>
#include <sys/wait.h>
int main(void){
  char b[128];
  for(int i=0;i<5;i++){
    pid_t p=fork();
    if(p==0){
      int n=snprintf(b,sizeof b,"CHILD self=%d ret=%d\n",(int)getpid(),(int)p);
      write(1,b,n); _exit(0);
    }
    int n=snprintf(b,sizeof b,"PARENT self=%d child=%d\n",(int)getpid(),(int)p);
    write(1,b,n);
    int st=0; waitpid(p,&st,0);
  }
  write(1,"DONE\n",5);
  return 0;
}
