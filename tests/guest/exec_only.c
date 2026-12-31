#include <unistd.h>
int main(void){ char *a[]={"/tmp/fork_true",0}; execv("/tmp/fork_true",a); return 127; }
