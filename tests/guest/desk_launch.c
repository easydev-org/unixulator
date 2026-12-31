/* desk_launch — start a real Arch desktop session inside a zone.
 *
 * Reads /etc/cube/desktop (session name) and starts the real desktop stack:
 *   dbus-daemon (session bus) -> xfconfd (if present) -> session components.
 * Every child shares one process group; the zone launcher kills the group.
 *
 * Sessions:
 *   xfce      xfwm4 + xfce4-panel + xfdesktop + thunar + xfce4-terminal
 *   i3        i3 -c /etc/i3/config
 *   mate      mate-session
 *   lxqt      startlxqt
 *   cinnamon  cinnamon-session
 *   <cmd>     exec the session command (generic)
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <fcntl.h>
#include <errno.h>
#include <signal.h>
#include <time.h>
#include <X11/Xlib.h>
#include <X11/Xutil.h>
#include <X11/Xatom.h>

static void msleep(int ms) { struct timespec ts = { ms / 1000, (long)(ms % 1000) * 1000000L }; nanosleep(&ts, NULL); }
static long now_ms(void) { struct timespec ts; clock_gettime(CLOCK_MONOTONIC, &ts); return ts.tv_sec * 1000L + ts.tv_nsec / 1000000L; }
static long g_t0;
static int ignore_x_error(Display *d, XErrorEvent *e) { (void)d; (void)e; return 0; }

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
  /* Enlightenment 0.28 creates no toplevel WM_CLASS="Enlightenment": it
   * advertises itself through EWMH instead (_NET_SUPPORTING_WM_CHECK points
   * at a hidden window whose _NET_WM_NAME is "Enlightenment"). */
  int ewmh = (strcasecmp(cls, "Enlightenment") == 0);
  Atom wm_check = ewmh ? XInternAtom(d, "_NET_SUPPORTING_WM_CHECK", False) : None;
  Atom wm_name = ewmh ? XInternAtom(d, "_NET_WM_NAME", False) : None;
  for (int i = 0; i < timeout_s * 5; i++) {
    if (ewmh) {
      Atom t; int fmt; unsigned long n = 0, after; unsigned char *data = NULL;
      if (XGetWindowProperty(d, root, wm_check, 0, 1, False, XA_WINDOW, &t, &fmt, &n, &after, &data) == Success && data && n == 1 && fmt == 32) {
        Window chk = *(Window *)data;
        XFree(data);
        unsigned char *nd = NULL; unsigned long nn = 0;
        if (chk && XGetWindowProperty(d, chk, wm_name, 0, 64, False, AnyPropertyType, &t, &fmt, &nn, &after, &nd) == Success && nd && nn > 0) {
          int hit = (strncasecmp((char *)nd, "Enlightenment", 13) == 0);
          XFree(nd);
          if (hit) return 1;
        } else if (nd) XFree(nd);
      } else if (data) XFree(data);
    }
    if (have_class(d, root, cls, 0)) return 1;
    while (XPending(d)) { XEvent ev; XNextEvent(d, &ev); }
    msleep(200);
  }
  return 0;
}
static pid_t spawn(const char *path, char *const argv[], const char *log) {
  pid_t p = fork();
  if (p == 0) {
    if (log) {
      int f = open(log, O_WRONLY | O_CREAT | O_TRUNC, 0666);
      if (f >= 0) { dup2(f, 1); dup2(f, 2); close(f); }
    }
    execv(path, argv);
    _exit(127);
  }
  return p;
}
static pid_t g_pids[16];
static const char *g_names[16];
static int g_npids = 0;
static void add_pid_named(pid_t p, const char *n) { if (p > 0 && g_npids < 16) { g_pids[g_npids] = p; g_names[g_npids++] = n; } }
static void cleanup_children(void) { for (int i = 0; i < g_npids; i++) if (g_pids[i] > 0) kill(g_pids[i], SIGKILL); }
static void on_term(int sig) { (void)sig; cleanup_children(); _exit(0); }

int main(void) {
  g_t0 = now_ms();
  setpgid(0, 0);
  signal(SIGTERM, on_term);
  signal(SIGINT, on_term);
  char sess[64] = "generic";
  { int f = open("/etc/cube/desktop", O_RDONLY); if (f >= 0) { char b[64]; ssize_t n = read(f, b, sizeof b - 1); close(f); if (n > 0) { b[n] = 0; char *nl = strchr(b, '\n'); if (nl) *nl = 0; char *sp = strchr(b, ' '); if (sp) *sp = 0; snprintf(sess, sizeof sess, "%s", b); } } }
  mkdir("/tmp/xfcfg", 0700);
  mkdir("/tmp/xfcfg/xfce4", 0700);
  mkdir("/tmp/xfcfg/xfce4/xfconf", 0700);
  mkdir("/tmp/xfcfg/xfce4/xfconf/xfce-perchannel-xml", 0700);
  mkdir("/tmp/xfrun", 0700); chmod("/tmp/xfrun", 0700);
  mkdir("/root", 0700);
  setenv("XDG_RUNTIME_DIR", "/tmp/xfrun", 1);
  setenv("XDG_CONFIG_HOME", "/tmp/xfcfg", 1);
  setenv("XDG_CONFIG_DIRS", "/etc/xdg", 1);
  setenv("XDG_DATA_DIRS", "/usr/share", 1);
  setenv("XDG_CACHE_HOME", "/tmp/xfcache", 1);
  setenv("HOME", "/root", 1);
  setenv("DBUS_SESSION_BUS_ADDRESS", "unix:path=/tmp/xf-bus", 1);
  setenv("DISPLAY", ":0", 1);
  setenv("XDG_SESSION_TYPE", "x11", 1);
  setenv("XDG_CURRENT_DESKTOP", sess, 1);
  setenv("GTK_THEME", "Adwaita", 1);
  setenv("LIBGL_ALWAYS_SOFTWARE", "1", 1);
  setenv("NO_AT_BRIDGE", "1", 1);
  setenv("SNAP", "1", 1);

  if (access("/usr/bin/dbus-daemon", X_OK) == 0) {
    char *dbus_argv[] = { "/usr/bin/dbus-daemon", "--session", "--address=unix:path=/tmp/xf-bus", "--nofork", NULL };
    pid_t sp = spawn("/usr/bin/dbus-daemon", dbus_argv, "/tmp/dbus.log");
    add_pid_named(sp, "dbus");
    printf("SPAWN dbus=%d t=%ld\n", (int)sp, now_ms() - g_t0); fflush(stdout);
    msleep(400);
  }
  /* Cinnamon's keyboard/locale/etc. code talks to the SYSTEM bus
   * (org.freedesktop.locale1 over DBus); in the zone there is no system bus,
   * so start a private permissive one and point DBUS_SYSTEM_BUS_ADDRESS at it.
   * Without this cinnamon's JS main.js throws and exits right after startup. */
  if (strcmp(sess, "cinnamon") == 0 || strcmp(sess, "cinnamon-wayland") == 0) {
    FILE *bf = fopen("/tmp/sysbus.conf", "w");
    if (bf) {
      fputs("<busconfig><type>system</type>"
            "<listen>unix:path=/tmp/xf-sysbus</listen>"
            "<servicedir>/tmp/dbus-services</servicedir>"
            "<auth>EXTERNAL</auth>"
            "<policy context=\"default\">"
            "<allow user=\"*\"/><allow own=\"*\"/>"
            "<allow send_destination=\"*\" eavesdrop=\"true\"/>"
            "<allow eavesdrop=\"true\"/>"
            "</policy></busconfig>\n", bf);
      fclose(bf);
      char *sb[] = { "/usr/bin/dbus-daemon", "--config-file=/tmp/sysbus.conf", "--nofork", "--nopidfile", NULL };
      pid_t sp = spawn("/usr/bin/dbus-daemon", sb, "/tmp/sysbus.log");
      add_pid_named(sp, "dbus-sys");
      setenv("DBUS_SYSTEM_BUS_ADDRESS", "unix:path=/tmp/xf-sysbus", 1);
      printf("SPAWN dbus-sys=%d t=%ld\n", (int)sp, now_ms() - g_t0); fflush(stdout);
      msleep(300);
      /* Muffin/cinnamon native backend takes logind control on the system bus. */
      if (access("/tmp/fake_logind", X_OK) == 0) {
        char *lb[] = { "/tmp/fake_logind", NULL };
        pid_t lp = spawn("/tmp/fake_logind", lb, "/tmp/fake_logind.log");
        add_pid_named(lp, "fake-logind");
        msleep(300);
      }
    }
  }
  if (access("/usr/lib/x86_64-linux-gnu/xfce4/xfconf/xfconfd", X_OK) == 0 || access("/usr/lib/xfce4/xfconf/xfconfd", X_OK) == 0) {
    const char *xp = access("/usr/lib/x86_64-linux-gnu/xfce4/xfconf/xfconfd", X_OK) == 0 ? "/usr/lib/x86_64-linux-gnu/xfce4/xfconf/xfconfd" : "/usr/lib/xfce4/xfconf/xfconfd";
    char *xv[] = { (char *)xp, NULL };
    pid_t sp = spawn(xp, xv, "/tmp/xfconfd.log");
    add_pid_named(sp, "xfconfd");
    printf("SPAWN xfconfd=%d t=%ld\n", (int)sp, now_ms() - g_t0); fflush(stdout);
    msleep(500);
  }
  Display *d = NULL;
  for (int i = 0; i < 600 && !d; i++) { d = XOpenDisplay(":0"); if (!d) msleep(200); }
  if (d) XSetErrorHandler(ignore_x_error);
  printf("DESK_LAUNCH_DISPLAY=%d session=%s t=%ld\n", d ? 1 : 0, sess, now_ms() - g_t0); fflush(stdout);

  if (strcmp(sess, "xfce") == 0) {
    char *wm_argv[] = { "/usr/bin/xfwm4", "--replace", "--compositor=off", NULL };
    pid_t sp = spawn("/usr/bin/xfwm4", wm_argv, "/tmp/wm.out"); add_pid_named(sp, "xfwm4");
    printf("SPAWN xfwm4=%d t=%ld\n", (int)sp, now_ms() - g_t0); fflush(stdout);
    { int wc = wait_class(d, "Xfwm4", 60); printf("DESK_STAGE xfwm4=%d t=%ld\n", wc, now_ms() - g_t0); fflush(stdout); }
    char *pa[] = { "/usr/bin/xfce4-panel", NULL };
    sp = spawn("/usr/bin/xfce4-panel", pa, "/tmp/panel.out"); add_pid_named(sp, "panel");
    char *da[] = { "/usr/bin/xfdesktop", NULL };
    sp = spawn("/usr/bin/xfdesktop", da, "/tmp/desktop.out"); add_pid_named(sp, "xfdesktop");
    char *ta[] = { "/usr/bin/thunar", "/", NULL };
    sp = spawn("/usr/bin/thunar", ta, "/tmp/thunar.out"); add_pid_named(sp, "thunar");
    char *te[] = { "/usr/bin/xfce4-terminal", "--title=Xfce Terminal", NULL };
    sp = spawn("/usr/bin/xfce4-terminal", te, "/tmp/terminal.out"); add_pid_named(sp, "terminal");
    printf("SPAWN xfce-components t=%ld\n", now_ms() - g_t0); fflush(stdout);
  } else if (strcmp(sess, "i3") == 0) {
    char *wm_argv[] = { "/usr/bin/i3", "-c", "/etc/i3/config", NULL };
    pid_t sp = spawn("/usr/bin/i3", wm_argv, "/tmp/wm.out"); add_pid_named(sp, "i3");
    printf("SPAWN i3=%d t=%ld\n", (int)sp, now_ms() - g_t0); fflush(stdout);
    { int wc = wait_class(d, "i3bar", 60); printf("DESK_STAGE i3bar=%d t=%ld\n", wc, now_ms() - g_t0); fflush(stdout); }
  } else if (strcmp(sess, "mate") == 0) {
    /* Start the real MATE components directly (mate-session itself refuses to
     * run without logind/ConsoleKit/GSettings): marco (WM) + mate-panel +
     * caja (file manager) + mate-terminal. */
    char *wm_argv[] = { "/usr/bin/marco", "--replace", NULL };
    pid_t sp = spawn("/usr/bin/marco", wm_argv, "/tmp/wm.out"); add_pid_named(sp, "marco");
    printf("SPAWN marco=%d t=%ld\n", (int)sp, now_ms() - g_t0); fflush(stdout);
    { int wc = wait_class(d, "Marco", 60); printf("DESK_STAGE marco=%d t=%ld\n", wc, now_ms() - g_t0); fflush(stdout); }
    char *pa[] = { "/usr/bin/mate-panel", NULL };
    sp = spawn("/usr/bin/mate-panel", pa, "/tmp/panel.out"); add_pid_named(sp, "panel");
    char *ca[] = { "/usr/bin/caja", "/", NULL };
    sp = spawn("/usr/bin/caja", ca, "/tmp/desktop.out"); add_pid_named(sp, "caja");
    char *ta[] = { "/usr/bin/mate-terminal", NULL };
    sp = spawn("/usr/bin/mate-terminal", ta, "/tmp/terminal.out"); add_pid_named(sp, "terminal");
    printf("SPAWN mate-components t=%ld\n", now_ms() - g_t0); fflush(stdout);
  } else if (strcmp(sess, "lxqt") == 0) {
    /* LXQt components directly: openbox (WM) + lxqt-panel + pcmanfm-qt +
     * qterminal (lxqt-session waits on session-manager services). */
    char *wm_argv[] = { "/usr/bin/openbox", "--sm-disable", NULL };
    pid_t sp = spawn("/usr/bin/openbox", wm_argv, "/tmp/wm.out"); add_pid_named(sp, "openbox");
    printf("SPAWN openbox=%d t=%ld\n", (int)sp, now_ms() - g_t0); fflush(stdout);
    { int wc = wait_class(d, "openbox", 8); printf("DESK_STAGE openbox=%d t=%ld\n", wc, now_ms() - g_t0); fflush(stdout); }
    char *pa[] = { "/usr/bin/lxqt-panel", NULL };
    sp = spawn("/usr/bin/lxqt-panel", pa, "/tmp/panel.out"); add_pid_named(sp, "panel");
    char *ca[] = { "/usr/bin/pcmanfm-qt", "/", NULL };
    sp = spawn("/usr/bin/pcmanfm-qt", ca, "/tmp/desktop.out"); add_pid_named(sp, "pcmanfm-qt");
    char *ta[] = { "/usr/bin/qterminal", NULL };
    sp = spawn("/usr/bin/qterminal", ta, "/tmp/terminal.out"); add_pid_named(sp, "qterminal");
    printf("SPAWN lxqt-components t=%ld\n", now_ms() - g_t0); fflush(stdout);
  } else if (strcmp(sess, "flashback") == 0) {
    /* GNOME Flashback (X11): metacity (WM) + gnome-panel + nautilus. */
    char *wm_argv[] = { "/usr/bin/metacity", "--replace", NULL };
    pid_t sp = spawn("/usr/bin/metacity", wm_argv, "/tmp/wm.out"); add_pid_named(sp, "metacity");
    printf("SPAWN metacity=%d t=%ld\n", (int)sp, now_ms() - g_t0); fflush(stdout);
    { int wc = wait_class(d, "Metacity", 60); printf("DESK_STAGE metacity=%d t=%ld\n", wc, now_ms() - g_t0); fflush(stdout); }
    char *pa[] = { "/usr/bin/gnome-panel", NULL };
    sp = spawn("/usr/bin/gnome-panel", pa, "/tmp/panel.out"); add_pid_named(sp, "gnome-panel");
    printf("SPAWN flashback-components t=%ld\n", now_ms() - g_t0); fflush(stdout);
  } else if (strcmp(sess, "enlightenment") == 0) {
    /* Enlightenment's E_Sys module connects to the system bus. There is no
     * system bus in the zone, so start a private permissive one and point
     * DBUS_SYSTEM_BUS_ADDRESS at it.  Provide .service files for the UDisks
     * stub BEFORE dbus-daemon starts: StartServiceByName looks up servicedir
     * before checking whether the name is already owned. */
    mkdir("/tmp/dbus-services", 0755);
    {
      const char *svcs[2][2] = {
        { "org.freedesktop.UDisks2.service", "org.freedesktop.UDisks2" },
        { "org.freedesktop.UDisks.service", "org.freedesktop.UDisks" },
      };
      for (int si = 0; si < 2; si++) {
        char sp[128];
        snprintf(sp, sizeof sp, "/tmp/dbus-services/%s", svcs[si][0]);
        FILE *sf = fopen(sp, "w");
        if (sf) {
          fprintf(sf, "[D-BUS Service]\nName=%s\nExec=/tmp/fake_udisks2\n", svcs[si][1]);
          fclose(sf);
        }
      }
    }
    FILE *bf = fopen("/tmp/sysbus.conf", "w");
    if (bf) {
      fputs("<busconfig><type>system</type>"
            "<listen>unix:path=/tmp/xf-sysbus</listen>"
            "<servicedir>/tmp/dbus-services</servicedir>"
            "<auth>EXTERNAL</auth>"
            "<policy context=\"default\">"
            "<allow user=\"*\"/><allow own=\"*\"/>"
            "<allow send_destination=\"*\" eavesdrop=\"true\"/>"
            "<allow eavesdrop=\"true\"/>"
            "</policy></busconfig>\n", bf);
      fclose(bf);
      char *sb[] = { "/usr/bin/dbus-daemon", "--config-file=/tmp/sysbus.conf", "--nofork", "--nopidfile", NULL };
      pid_t sp = spawn("/usr/bin/dbus-daemon", sb, "/tmp/sysbus.log");
      add_pid_named(sp, "dbus-sys");
      setenv("DBUS_SYSTEM_BUS_ADDRESS", "unix:path=/tmp/xf-sysbus", 1);
      printf("SPAWN dbus-sys=%d t=%ld\n", (int)sp, now_ms() - g_t0); fflush(stdout);
      msleep(300);
      /* Minimal org.freedesktop.UDisks2 stub: the trim rootfs has no udisksd,
       * and enlightenment_fm's StartServiceByName callback aborts module init
       * when activation fails (it parses the error body as a uint). */
      if (access("/tmp/fake_udisks2", X_OK) == 0) {
        char *ub[] = { "/tmp/fake_udisks2", NULL };
        pid_t up = spawn("/tmp/fake_udisks2", ub, "/tmp/fake_udisks2.log");
        add_pid_named(up, "fake-udisks2");
        msleep(200);
      }
    }
    /* enlightenment refuses to run directly: use the enlightenment_start
     * launcher which sets up paths/env and execs the real binary. */
    char *ea[] = { "/usr/bin/enlightenment_start", NULL };
    pid_t sp = spawn("/usr/bin/enlightenment_start", ea, "/tmp/wm.out"); add_pid_named(sp, "enlightenment");
    printf("SPAWN enlightenment=%d t=%ld\n", (int)sp, now_ms() - g_t0); fflush(stdout);
    { int wc = wait_class(d, "Enlightenment", 60); printf("DESK_STAGE enlightenment=%d t=%ld\n", wc, now_ms() - g_t0); fflush(stdout); }
  } else if (strcmp(sess, "wayfire") == 0) {
    /* Wayfire refuses to run as root: drop to uid/gid 1000 first. */
    setgid(1000); setuid(1000);
    char *sa[] = { "/usr/bin/wayfire", NULL };
    pid_t sp = spawn("/usr/bin/wayfire", sa, "/tmp/wm.out"); add_pid_named(sp, "wayfire");
    printf("SPAWN wayfire=%d t=%ld\n", (int)sp, now_ms() - g_t0); fflush(stdout);
    msleep(2000);
  } else if (strcmp(sess, "qtile") == 0) {
    /* Qtile is a Python window manager: start it directly with a minimal
     * config that draws a bar (the assertion that the session is up). */
    /* XDG_CONFIG_HOME is /tmp/xfcfg (set above): write the minimal config
     * there and pass it with -c so qtile does not copy/use its default config
     * (which pulls in widgets that need extra deps). */
    mkdir("/tmp/xfcfg/qtile", 0700);
    { int f = open("/tmp/xfcfg/qtile/config.py", O_WRONLY | O_CREAT | O_TRUNC, 0666);
      if (f >= 0) { const char *cfg = "from libqtile import bar, layout\nfrom libqtile.config import Screen\nscreens = [Screen(top=bar.Bar([], 24))]\nkeys = []\nmouse = []\nlayouts = [layout.Tile()]\nfloating_layout = layout.Floating()\nwmname = \"qtile\"\n"; if (write(f, cfg, strlen(cfg)) < 0) {} close(f); } }
    /* /usr/bin/qtile is a python script wrapper. Run it through python3 via
     * runpy with sys.argv set explicitly (running the script by path can
     * corrupt argv under the zone ABI). The minimal config is passed with -c
     * (XDG_CONFIG_HOME points at /tmp/xfcfg, so ~/.config is not qtile's). */
    const char *qpy =
      "import sys, runpy\n"
      "sys.argv = ['/usr/bin/qtile', 'start', '-p', '/tmp/qtile.log', '-c', '/tmp/xfcfg/qtile/config.py']\n"
      "runpy.run_path('/usr/bin/qtile', run_name='__main__')\n";
    char *sa[] = { "/usr/bin/python3", "-u", "-c", (char *)qpy, NULL };
    pid_t sp = spawn("/usr/bin/python3", sa, "/tmp/wm.out"); add_pid_named(sp, "qtile");
    printf("SPAWN qtile=%d t=%ld\n", (int)sp, now_ms() - g_t0); fflush(stdout);
    { int wc = wait_class(d, "qtile", 8); printf("DESK_STAGE qtile=%d t=%ld\n", wc, now_ms() - g_t0); fflush(stdout); }
  } else if (strcmp(sess, "cinnamon") == 0) {
    /* Cinnamon 6.x is both the window manager and the desktop shell (it embeds
     * libmuffin); a separate muffin process would fight it for the WM selection
     * and crash when replaced. Start cinnamon --replace plus nemo (file manager). */
    /* On the X11 launcher path force the X11 backend; the native (Wayland)
     * backend needs DRM devices which the zone has no access to. */
    char *ca[] = { "/usr/bin/cinnamon", "--x11", "--replace", NULL };
    pid_t sp = spawn("/usr/bin/cinnamon", ca, "/tmp/wm.out"); add_pid_named(sp, "cinnamon");
    printf("SPAWN cinnamon=%d t=%ld\n", (int)sp, now_ms() - g_t0); fflush(stdout);
    { int wc = wait_class(d, "cinnamon", 60); printf("DESK_STAGE cinnamon=%d t=%ld\n", wc, now_ms() - g_t0); fflush(stdout); }
    char *na[] = { "/usr/bin/nemo", "/", NULL };
    sp = spawn("/usr/bin/nemo", na, "/tmp/desktop.out"); add_pid_named(sp, "nemo");
    printf("SPAWN cinnamon-components t=%ld\n", now_ms() - g_t0); fflush(stdout);
  } else {
    printf("DESK_LAUNCH_UNKNOWN_SESSION %s\n", sess); fflush(stdout);
  }
  if (d) XCloseDisplay(d);
  { int f = open("/tmp/xfce_ready", O_WRONLY | O_CREAT | O_TRUNC, 0666); if (f >= 0) { if (write(f, "1\n", 2) < 0) {} close(f); } }
  printf("DESK_LAUNCH_STARTED n=%d t=%ld\n", g_npids, now_ms() - g_t0); fflush(stdout);
  const char *logs[] = { "/tmp/dbus.log", "/tmp/xfconfd.log", "/tmp/wm.out", "/tmp/panel.out", "/tmp/desktop.out", "/tmp/thunar.out", "/tmp/terminal.out", "/tmp/qtile.log", "/root/.e-log.log", "/tmp/fake_udisks2.log" };
  long log_off[10] = {0,0,0,0,0,0,0,0,0,0};
  int tick = 0;
  for (;;) {
    int st = 0;
    pid_t p = waitpid(-1, &st, WNOHANG);
    if (p > 0) {
      const char *nm = "?";
      for (int i = 0; i < g_npids; i++) if (g_pids[i] == p) { nm = g_names[i]; g_pids[i] = -1; break; }
      printf("CHILD_EXIT name=%s pid=%d st=%d\n", nm, (int)p, st); fflush(stdout);
      if (strcmp(nm, "qtile") == 0) {
        int f = open("/tmp/wm.out", O_RDONLY);
        if (f >= 0) {
          char b[2048]; ssize_t n = read(f, b, sizeof b); close(f);
          printf("QTILE_LOG_BEGIN\n"); if (n > 0) { ssize_t w2 = write(1, b, (size_t)n); (void)w2; } printf("\nQTILE_LOG_END\n"); fflush(stdout);
        }
      }
    }
    /* keep the launcher (and thus the session) alive even if every child
     * exited: the zone launcher kills this process group when it stops. */
    if (++tick % 30 == 0) {
      printf("DESK_ALIVE");
      for (int i = 0; i < g_npids; i++) { if (g_pids[i] <= 0) continue; printf(" %s=%d", g_names[i], kill(g_pids[i], 0) == 0 ? 1 : 0); }
      printf("\n");
      for (int li = 0; li < 10; li++) {
        int lf = open(logs[li], O_RDONLY);
        if (lf < 0) continue;
        off_t sz = lseek(lf, 0, SEEK_END);
        if (sz > log_off[li]) {
          lseek(lf, log_off[li], SEEK_SET);
          char b[1600]; ssize_t n = read(lf, b, sizeof b - 1);
          if (n > 0) {
            b[n] = 0;
            for (ssize_t k = 0; k < n; k++) if (b[k] == '\n') b[k] = ' ';
            printf("DESK_LOGNEW %s: %s\n", logs[li], b);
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
