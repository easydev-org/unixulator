/* xfwm_launch — starts the minimal xfce4 window-manager stack inside a zone:
 *   dbus-daemon (session bus on a private socket) -> xfconfd -> xfwm4
 * The guest rootfs has no shell utilities, so this small C helper does the
 * directory setup and process spawning itself. It supervises xfwm4 (its
 * child) and, on xfwm4 exit or SIGTERM, terminates the private dbus-daemon
 * and xfconfd so the guest's linuxserver can reap all tasks cleanly. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <fcntl.h>
#include <signal.h>
#include <errno.h>
#include <time.h>

static void msleep(int ms) { struct timespec ts = { ms / 1000, (long)(ms % 1000) * 1000000L }; nanosleep(&ts, NULL); }

static pid_t spawn(const char *path, char *const argv[], const char *log) {
  pid_t p = fork();
  if (p == 0) {
    int f = open(log, O_WRONLY | O_CREAT | O_TRUNC, 0666);
    if (f >= 0) { dup2(f, 1); dup2(f, 2); close(f); }
    execv(path, argv);
    _exit(127);
  }
  return p;
}

static pid_t g_dbus = -1, g_xfconfd = -1, g_xfwm = -1;

static void cleanup_children(void) {
  if (g_xfwm > 0) { kill(g_xfwm, SIGKILL); }
  if (g_xfconfd > 0) { kill(g_xfconfd, SIGKILL); }
  if (g_dbus > 0) { kill(g_dbus, SIGKILL); }
}
static void on_term(int sig) { (void)sig; cleanup_children(); _exit(0); }

int main(void) {
  /* Own process group so the supervisor can freeze/kill the whole stack
   * (dbus-daemon, xfconfd, xfwm4) with one kill(-pid, sig). */
  setpgid(0, 0);
  signal(SIGTERM, on_term);
  signal(SIGINT, on_term);
  mkdir("/tmp/xfcfg", 0700);
  mkdir("/tmp/xfcfg/xfce4", 0700);
  mkdir("/tmp/xfcfg/xfce4/xfconf", 0700);
  mkdir("/tmp/xfcfg/xfce4/xfconf/xfce-perchannel-xml", 0700);
  mkdir("/tmp/xfrun", 0700);
  chmod("/tmp/xfrun", 0700);
  setenv("XDG_RUNTIME_DIR", "/tmp/xfrun", 1);
  setenv("XDG_CONFIG_HOME", "/tmp/xfcfg", 1);
  setenv("XDG_DATA_DIRS", "/usr/share", 1);
  setenv("DBUS_SESSION_BUS_ADDRESS", "unix:path=/tmp/xf-bus", 1);
  char *dbus_argv[] = { "/usr/bin/dbus-daemon", "--session", "--address=unix:path=/tmp/xf-bus", "--nofork", NULL };
  g_dbus = spawn("/usr/bin/dbus-daemon", dbus_argv, "/tmp/dbus.log");
  msleep(600);
  char *xfconf_argv[] = { "/usr/lib/x86_64-linux-gnu/xfce4/xfconf/xfconfd", NULL };
  g_xfconfd = spawn("/usr/lib/x86_64-linux-gnu/xfce4/xfconf/xfconfd", xfconf_argv, "/tmp/xfconfd.log");
  msleep(1000);
  char *wm_argv[] = { "/usr/bin/xfwm4", "--replace", "--compositor=off", NULL };
  g_xfwm = spawn("/usr/bin/xfwm4", wm_argv, "/tmp/wm.out");
  int st = 0;
  pid_t r = waitpid(g_xfwm, &st, 0);
  if (r == g_xfwm) {
    printf("XFWM_LAUNCH xfwm4 exited st=%d exited=%d code=%d sig=%d\n", st,
           WIFEXITED(st), WIFEXITED(st) ? WEXITSTATUS(st) : -1,
           WIFSIGNALED(st) ? WTERMSIG(st) : 0);
    {
      int f = open("/tmp/wm.out", O_RDONLY);
      if (f >= 0) {
        char b[1024]; ssize_t n; int total = 0;
        printf("XFWM_LAUNCH WMLOG_BEGIN\n");
        while ((n = read(f, b, sizeof b)) > 0) {
          if (write(1, b, n) < 0) break;
          total += (int)n;
          if (total > 8192) break;
        }
        close(f);
        printf("\nXFWM_LAUNCH WMLOG_END\n");
      } else {
        printf("XFWM_LAUNCH WMLOG_OPEN_FAIL errno=%d\n", errno);
      }
    }
    fflush(stdout);
  }
  cleanup_children();
  if (g_xfconfd > 0) { int s2 = 0; waitpid(g_xfconfd, &s2, WNOHANG); }
  if (g_dbus > 0) { int s3 = 0; waitpid(g_dbus, &s3, WNOHANG); }
  msleep(100);
  return WIFEXITED(st) ? WEXITSTATUS(st) : 1;
}
