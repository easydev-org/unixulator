#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <sys/wait.h>
int main(int argc, char **argv) {
  int n = argc > 1 ? atoi(argv[1]) : 200;
  int fails = 0;
  for (int i = 0; i < n; i++) {
    pid_t p = fork();
    if (p == 0) {
      char buf[32];
      int k = snprintf(buf, sizeof buf, "%d\n", i);
      write(1, buf, k);
      _exit(0);
    }
    if (p < 0) { fails++; continue; }
    int st = 0;
    waitpid(p, &st, 0);
    if (!WIFEXITED(st) || WEXITSTATUS(st) != 0) fails++;
  }
  printf("FORK_ONLY %s fails=%d/%d\n", fails ? "FAIL" : "OK", fails, n);
  return fails ? 1 : 0;
}
