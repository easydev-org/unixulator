/* xfce_launch — starts a real Xfce desktop stack inside a zone:
 *   dbus-daemon (session bus) -> xfconfd -> xfwm4
 *   -> xfce4-panel -> xfdesktop -> Thunar -> xfce4-terminal
 *
 * The guest rootfs has no shell utilities, so this helper sets up the
 * directories, starts the session bus + xfconfd, then launches xfwm4 and the
 * Xfce desktop components. Every child shares one process group so the zone
 * launcher can freeze/kill the whole stack with kill(-pgid, sig). */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <fcntl.h>
#include <signal.h>
#include <time.h>
#include <X11/Xlib.h>
#include <X11/Xutil.h>

static void msleep(int ms) { struct timespec ts = { ms / 1000, (long)(ms % 1000) * 1000000L }; nanosleep(&ts, NULL); }
static long now_ms(void) { struct timespec ts; clock_gettime(CLOCK_MONOTONIC, &ts); return ts.tv_sec * 1000L + ts.tv_nsec / 1000000L; }
static long g_t0;

static int ignore_x_error(Display *d, XErrorEvent *e) { (void)d; (void)e; return 0; }

/* Wait until a viewable top-level window whose WM_CLASS equals `cls` appears
 * (case-insensitive). Starting the Xfce components one after another at their
 * own pace avoids races on a slow emulated CPU: xfdesktop gives up if the WM
 * is not ready, and the panel/desktop won't map before xfwm4 manages them. */
static int have_class(Display *d, Window w, const char *cls, int depth) {
  if (depth > 3) return 0;
  Window rr, par, *kids = NULL; unsigned int nk = 0;
  int hit = 0;
  if (XQueryTree(d, w, &rr, &par, &kids, &nk)) {
    for (unsigned int i = 0; i < nk && !hit; i++) {
      XWindowAttributes wa;
      if (XGetWindowAttributes(d, kids[i], &wa) && wa.map_state == IsViewable && wa.width > 1 && wa.height > 1) {
        XClassHint ch;
        if (XGetClassHint(d, kids[i], &ch)) {
          if (ch.res_class && strcasecmp(ch.res_class, cls) == 0) hit = 1;
          if (ch.res_class) XFree(ch.res_class);
          if (ch.res_name) XFree(ch.res_name);
        }
      }
      if (!hit && depth < 2) hit = have_class(d, kids[i], cls, depth + 1);
    }
    if (kids) XFree(kids);
  }
  return hit;
}
static int wait_class(Display *d, const char *cls, int timeout_s) {
  if (!d) return 0;
  Window root = DefaultRootWindow(d);
  /* Poll at 200 ms so a component that is already mapped is not held back by
   * a coarse sleep (the earlier 3 s poll added seconds to every cold start). */
  for (int i = 0; i < timeout_s * 5; i++) {
    if (have_class(d, root, cls, 0)) return 1;
    while (XPending(d)) { XEvent ev; XNextEvent(d, &ev); }
    msleep(200);
  }
  return 0;
}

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

static pid_t g_pids[16];
static const char *g_names[16];
static int g_npids = 0;
static void add_pid_named(pid_t p, const char *n) { if (p > 0 && g_npids < 16) { g_pids[g_npids] = p; g_names[g_npids++] = n; } }
static void add_pid(pid_t p) { add_pid_named(p, "?"); }
static void cleanup_children(void) {
  for (int i = 0; i < g_npids; i++) if (g_pids[i] > 0) kill(g_pids[i], SIGKILL);
}
static void on_term(int sig) { (void)sig; cleanup_children(); _exit(0); }

int main(void) {
  g_t0 = now_ms();
  setpgid(0, 0);
  signal(SIGTERM, on_term);
  signal(SIGINT, on_term);
  mkdir("/tmp/xfcfg", 0700);
  mkdir("/tmp/xfcfg/xfce4", 0700);
  mkdir("/tmp/xfcfg/xfce4/xfconf", 0700);
  mkdir("/tmp/xfcfg/xfce4/xfconf/xfce-perchannel-xml", 0700);
  mkdir("/tmp/xfrun", 0700);
  chmod("/tmp/xfrun", 0700);
  mkdir("/root", 0700);
  setenv("XDG_RUNTIME_DIR", "/tmp/xfrun", 1);
  setenv("XDG_CONFIG_HOME", "/tmp/xfcfg", 1);
  setenv("XDG_CONFIG_DIRS", "/etc/xdg", 1);
  setenv("XDG_DATA_DIRS", "/usr/share", 1);
  setenv("XDG_CACHE_HOME", "/tmp/xfcache", 1);
  setenv("HOME", "/root", 1);
  setenv("DBUS_SESSION_BUS_ADDRESS", "unix:path=/tmp/xf-bus", 1);
  setenv("DISPLAY", ":0", 1);
  /* The Ubuntu gdk-pixbuf in this image routes PNG/SVG decoding through glycin,
   * whose sandboxed loader calls bwrap (unavailable in the zone); SNAP=1 makes
   * glycin run its loader unsandboxed in-process. */
  setenv("SNAP", "1", 1);
  setenv("GTK_THEME", "Adwaita", 1);

  char *dbus_argv[] = { "/usr/bin/dbus-daemon", "--session", "--address=unix:path=/tmp/xf-bus", "--nofork", NULL };
  pid_t sp; sp = spawn("/usr/bin/dbus-daemon", dbus_argv, "/tmp/dbus.log"); add_pid_named(sp, "dbus"); printf("SPAWN dbus=%d t=%ld\n", (int)sp, now_ms()-g_t0);
  msleep(500);
  char *xfconf_argv[] = { "/usr/lib/x86_64-linux-gnu/xfce4/xfconf/xfconfd", NULL };
  sp = spawn("/usr/lib/x86_64-linux-gnu/xfce4/xfconf/xfconfd", xfconf_argv, "/tmp/xfconfd.log"); add_pid_named(sp, "xfconfd"); printf("SPAWN xfconfd=%d t=%ld\n", (int)sp, now_ms()-g_t0);
  msleep(700);
  Display *d = NULL;
  for (int i = 0; i < 600 && !d; i++) { d = XOpenDisplay(":0"); if (!d) msleep(200); }
  if (d) XSetErrorHandler(ignore_x_error);
  printf("XFCE_LAUNCH_DISPLAY=%d t=%ld\n", d ? 1 : 0, now_ms()-g_t0); fflush(stdout);
  /* Start each component and wait for its mapped window (bounded) so that a
   * slow-cold-start component never races the ones after it. */
  char *wm_argv[] = { "/usr/bin/xfwm4", "--replace", "--compositor=off", NULL };
  sp = spawn("/usr/bin/xfwm4", wm_argv, "/tmp/wm.out"); add_pid_named(sp, "xfwm4"); printf("SPAWN xfwm4=%d t=%ld\n", (int)sp, now_ms()-g_t0); fflush(stdout);
  { int wc = wait_class(d, "Xfwm4", 60); printf("XFCE_STAGE xfwm4=%d t=%ld\n", wc, now_ms()-g_t0); fflush(stdout);
    if (!wc) {
      int lf = open("/tmp/wm.out", O_RDONLY);
      if (lf >= 0) { char b[1024]; ssize_t n = read(lf, b, sizeof b - 1); close(lf); if (n > 0) { b[n] = 0; printf("XFCE_WMLOG %s\n", b); } }
      lf = open("/tmp/dbus.log", O_RDONLY);
      if (lf >= 0) { char b[1024]; ssize_t n = read(lf, b, sizeof b - 1); close(lf); if (n > 0) { b[n] = 0; printf("XFCE_DBUSLOG %s\n", b); } }
      fflush(stdout);
    }
  }
  char *panel_argv[] = { "/usr/bin/xfce4-panel", NULL };
  sp = spawn("/usr/bin/xfce4-panel", panel_argv, "/tmp/panel.out"); add_pid_named(sp, "panel"); printf("SPAWN panel=%d t=%ld\n", (int)sp, now_ms()-g_t0); fflush(stdout);
  char *desk_argv[] = { "/usr/bin/xfdesktop", NULL };
  sp = spawn("/usr/bin/xfdesktop", desk_argv, "/tmp/desktop.out"); add_pid_named(sp, "xfdesktop"); printf("SPAWN xfdesktop=%d t=%ld\n", (int)sp, now_ms()-g_t0); fflush(stdout);
  char *thunar_argv[] = { "/usr/bin/thunar", "/", NULL };
  sp = spawn("/usr/bin/thunar", thunar_argv, "/tmp/thunar.out"); add_pid_named(sp, "thunar"); printf("SPAWN thunar=%d t=%ld\n", (int)sp, now_ms()-g_t0); fflush(stdout);
  char *term_argv[] = { "/usr/bin/xfce4-terminal", "--title=Xfce Terminal", NULL };
  sp = spawn("/usr/bin/xfce4-terminal", term_argv, "/tmp/terminal.out"); add_pid_named(sp, "terminal"); printf("SPAWN terminal=%d t=%ld\n", (int)sp, now_ms()-g_t0); fflush(stdout);
  if (d) XCloseDisplay(d);
  /* Tell xfce_check the stack is launched (it waits for this file before
   * polling the X tree, so the two helpers do not compete for the emulated
   * CPU while the GTK apps cold-start). */
  { int f = open("/tmp/xfce_ready", O_WRONLY | O_CREAT | O_TRUNC, 0666); if (f >= 0) { if (write(f, "1\n", 2) < 0) {} close(f); } }
  printf("XFCE_LAUNCH_STARTED n=%d t=%ld\n", g_npids, now_ms()-g_t0);
  fflush(stdout);
  /* Stay alive supervising the stack until killed (the zone launcher freezes
   * / terminates the whole process group). Report any child that exits so
   * early crashes are visible in the serial log. */
  const char *logs[] = { "/tmp/dbus.log", "/tmp/xfconfd.log", "/tmp/wm.out", "/tmp/panel.out",
                         "/tmp/desktop.out", "/tmp/thunar.out", "/tmp/terminal.out" };
  long log_off[7] = {0,0,0,0,0,0,0};
  int tick = 0;
  for (;;) {
    int st = 0;
    pid_t p = waitpid(-1, &st, WNOHANG);
    if (p > 0) {
      const char *nm = "?";
      for (int i = 0; i < g_npids; i++) if (g_pids[i] == p) { nm = g_names[i]; g_pids[i] = -1; break; }
      printf("CHILD_EXIT name=%s pid=%d st=%d\n", nm, (int)p, st);
      fflush(stdout);
    }
    /* Every 15 s: report child liveness and any new log output so a hung
     * component is visible in the serial log. */
    if (++tick % 30 == 0) {
      printf("XFCE_ALIVE");
      for (int i = 0; i < g_npids; i++) {
        if (g_pids[i] <= 0) continue;
        printf(" %s=%d", g_names[i], kill(g_pids[i], 0) == 0 ? 1 : 0);
      }
      printf("\n");
      for (int li = 0; li < 7; li++) {
        int lf = open(logs[li], O_RDONLY);
        if (lf < 0) continue;
        off_t sz = lseek(lf, 0, SEEK_END);
        if (sz > log_off[li]) {
          lseek(lf, log_off[li], SEEK_SET);
          char b[400]; ssize_t n = read(lf, b, sizeof b - 1);
          if (n > 0) {
            b[n] = 0;
            for (ssize_t k = 0; k < n; k++) if (b[k] == '\n') b[k] = ' ';
            printf("XFCE_LOGNEW %s: %s\n", logs[li], b);
            log_off[li] += n;
          }
        }
        close(lf);
      }
      fflush(stdout);
    }
    msleep(500);
  }
}
