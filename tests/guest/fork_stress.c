/* fork_stress — minimal fork()+execv() child reproducer for the x11_launcher
 * fork flake (child dies with RIP == pid right after fork in _Fork's return
 * path).  Loops: fork a child, child does setenv + execv(/bin/true) (or the
 * path in argv[1]); parent waits.  Prints FORK_STRESS_OK when all children
 * exited 0, FORK_STRESS_FAIL <n> otherwise. */
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <sys/wait.h>
#include <string.h>

int main(int argc, char **argv) {
  const char *prog = argc > 1 ? argv[1] : "/bin/true";
  int n = argc > 2 ? atoi(argv[2]) : 200;
  int fails = 0;
  for (int i = 0; i < n; i++) {
    pid_t p = fork();
    if (p == 0) {
      setenv("DISPLAY", ":0", 1);
      setenv("HOME", "/root", 1);
      setenv("TMPDIR", "/tmp", 1);
      char *a[] = { (char *)prog, NULL };
      execv(prog, a);
      _exit(127);
    }
    if (p < 0) { fails++; continue; }
    int st = 0;
    waitpid(p, &st, 0);
    if (!WIFEXITED(st) || WEXITSTATUS(st) != 0) fails++;
  }
  printf("FORK_STRESS %s fails=%d/%d\n", fails ? "FAIL" : "OK", fails, n);
  return fails ? 1 : 0;
}
