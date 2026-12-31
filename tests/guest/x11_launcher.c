/* x11_launcher — guest-side orchestrator: starts Xorg on /dev/fb0, waits for
 * the X server to finish initializing and accept connections, runs an X11
 * client, then stops the server. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/wait.h>
#include <sys/stat.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <fcntl.h>
#include <time.h>
#include <signal.h>
#include <dirent.h>
#include <errno.h>

static long now_ms(void) {
  struct timespec ts; clock_gettime(CLOCK_MONOTONIC, &ts);
  return (long)ts.tv_sec * 1000L + ts.tv_nsec / 1000000L;
}
static void msleep(int ms) {
  struct timespec ts = { ms / 1000, (long)(ms % 1000) * 1000000L };
  nanosleep(&ts, NULL);
}
static void dump_log(const char *tag) {
  int lf = open("/tmp/xorg.log", O_RDONLY);
  if (lf < 0) { printf("XLAUNCH_LOG_%s_OPEN_FAIL\n", tag); return; }
  char b[1024]; ssize_t n;
  printf("XLAUNCH_LOG_%s_BEGIN\n", tag);
  while ((n = read(lf, b, sizeof b)) > 0) { if (write(1, b, n) < 0) break; }
  close(lf);
  printf("\nXLAUNCH_LOG_%s_END\n", tag);
}
static int log_has(const char *needle, int *size_out) {
  int lf = open("/tmp/xorg.log", O_RDONLY);
  if (lf < 0) { if (size_out) *size_out = 0; return 0; }
  static char buf[65536];
  ssize_t n = read(lf, buf, sizeof buf - 1); close(lf);
  if (n < 0) n = 0;
  buf[n] = 0;
  if (size_out) *size_out = (int)n;
  return strstr(buf, needle) != NULL;
}
static pid_t run(char *const argv[]) {
  pid_t p = fork();
  if (p == 0) {
    if (strstr(argv[0], "x11demo") || strstr(argv[0], "x11multi") || strstr(argv[0], "wlscreencopy") || strstr(argv[0], "kwin_capture") || strstr(argv[0], "gnome_capture") || strstr(argv[0], "xfce_check")) {
      int f = open("/tmp/demo.out", O_WRONLY|O_CREAT|O_TRUNC, 0666);
      if (f >= 0) { dup2(f, 1); dup2(f, 2); close(f); }
    }
    if (strstr(argv[0], "wlr-randr")) {
      int f = open("/tmp/wm.out", O_WRONLY|O_CREAT|O_TRUNC, 0666);
      if (f >= 0) { dup2(f, 1); dup2(f, 2); close(f); }
    }
    if (strstr(argv[0], "/python3") ||
        (getenv("WAYLAND_LAUNCHER") && !strstr(argv[0], "wlscreencopy") && !strstr(argv[0], "kwin_capture") && !strstr(argv[0], "gnome_capture") && !strstr(argv[0], "fake_session") && !strstr(argv[0], "fake_logind") && !strstr(argv[0], "fake_accounts") && !strstr(argv[0], "fake_a11y") && !strstr(argv[0], "at-spi"))) {
      /* Wayland compositors (gnome-shell, qtile) can spam the serial console;
       * their stdout/stderr goes to $XLAUNCH_COMP_LOG (default /tmp/comp.out).
       * Wayland clients keep their own /tmp/demo.out redirection above. */
      const char *cl = getenv("XLAUNCH_COMP_LOG");
      int f = open(cl && cl[0] ? cl : "/tmp/comp.out", O_WRONLY|O_CREAT|O_TRUNC, 0666);
      if (f >= 0) { dup2(f, 1); dup2(f, 2); close(f); }
    }
    if (strstr(argv[0], "tint2")) {
      /* Panel chatter would flood the serial console (no flow control). */
      int f = open("/tmp/panel.out", O_WRONLY|O_CREAT|O_TRUNC, 0666);
      if (f >= 0) { dup2(f, 1); dup2(f, 2); close(f); }
    }
    setenv("DISPLAY", ":0", 1);
    setenv("HOME", "/root", 1);
    setenv("TMPDIR", "/tmp", 1);
    if (getenv("X11_EVDEV")) setenv("X11_NO_XTEST", "1", 1);
    if (getenv("X11_WM")) setenv("X11_WM_MODE", "1", 1);
    execv(argv[0], argv);
    printf("EXEC_FAIL %s\n", argv[0]);
    _exit(127);
  }
  return p;
}

int main(int argc, char **argv) {
  setvbuf(stdout, NULL, _IONBF, 0);
  const char *client = argc > 1 ? argv[1] : "/bin/x11demo";
  long t0 = now_ms();
  mkdir("/tmp/.X11-unix", 0777);
  chmod("/tmp/.X11-unix", 0777);
  mkdir("/var/lib/xkb", 0777);
  char *xorg_argv[] = {
    "/usr/lib/xorg/Xorg", ":0",
    "-config", "/etc/X11/xorg.conf",
    "-modulepath", "/usr/lib/xorg/modules",
    /* No -terminate: the readiness probe below connects and immediately
     * closes, and -terminate would make Xorg exit as soon as its last client
     * disconnects (racy once startup is fast). The launcher stops Xorg itself. */
    "-nolisten", "tcp", "-noreset",
    "-logfile", "/tmp/xorg.log",
    NULL
  };
  if (getenv("WAYLAND_LAUNCHER")) {
    /* Wayland compositor mode: the launcher just runs the compositor (sway or
     * labwc) and the Wayland client; no Xorg, no WM. */
    printf("XLAUNCH_START\n"); fflush(stdout);
    const char *comp = getenv("WAYLAND_COMPOSITOR");
    char *comp_argv[32]; int cn = 0;
    /* A compositor whose path is a Python script (e.g. the qtile-wayland
     * wrapper) must be run through python3: script-path execs are not handled
     * correctly under the zone ABI. */
    static char qwl_code[512];
    if (comp && strstr(comp, "qtile-wayland")) {
      /* Run the Python wrapper through `python3 -c runpy` (script-path execs
       * enter the REPL under the zone ABI). */
      snprintf(qwl_code, sizeof qwl_code,
               "import runpy; runpy.run_path(\"%s\", run_name=\"__main__\")", comp);
      comp_argv[cn++] = (char *)"/usr/bin/python3";
      comp_argv[cn++] = (char *)"-c";
      comp_argv[cn++] = qwl_code;
    } else {
      comp_argv[cn++] = (char *)(comp && comp[0] ? comp : "/usr/bin/sway");
    }
    const char *ca = getenv("WAYLAND_COMPOSITOR_ARGS");
    if (ca && ca[0]) {
      static char cargs[256];
      strncpy(cargs, ca, sizeof cargs - 1); cargs[sizeof cargs - 1] = 0;
      /* shell-like split: whitespace separates args, double quotes group a
       * single argv containing spaces (e.g. phoc -E "/usr/lib/phosh/phosh --session=phosh"). */
      char *p = cargs;
      while (*p && cn < 31) {
        while (*p == ' ' || *p == '\t') p++;
        if (!*p) break;
        char *start;
        if (*p == '"') {
          p++;
          start = p;
          while (*p && *p != '"') p++;
          if (*p == '"') { *p++ = 0; }
        } else {
          start = p;
          while (*p && *p != ' ' && *p != '\t') p++;
          if (*p) { *p++ = 0; }
        }
        comp_argv[cn++] = start;
      }
    }
    comp_argv[cn] = NULL;
    /* Create the runtime dir BEFORE starting the compositor (sway binds its
     * Wayland socket there at startup). */
    /* NOTE: setuid(1000) is deferred until just before the compositor starts
     * (below).  Setting it before the session/system bus helpers made
     * dbus-daemon & stubs run unprivileged, and in some roots (hyprland) the
     * session bus then could not create its runtime dir and refused clients
     * ("no bus" in fakesession / no logind for libseat). */
    /* Create XDG_RUNTIME_DIR before any service is started: dbus-daemon needs
     * it for its transient service directory, and dconf clients need it for
     * the user database shm file (without it dconf commits time out). */
    {
      const char *rt0 = getenv("XDG_RUNTIME_DIR");
      if (rt0 && rt0[0]) { mkdir(rt0, 0700); chmod(rt0, 0700); }
    }
    /* Start a private session bus in wayland mode when DBUS_SESSION_BUS_ADDRESS
     * is set but no bus is running (gnome-shell/mutter need one). */
    {
      const char *ba = getenv("DBUS_SESSION_BUS_ADDRESS");
      if (ba && strstr(ba, "unix:path=")) {
        const char *p = strstr(ba, "unix:path=") + 10;
        char bpath[128]; int n = 0;
        while (p[n] && p[n] != (char)44 && n < 120) { bpath[n] = p[n]; n++; }
        bpath[n] = 0;
        if (access("/usr/bin/dbus-daemon", X_OK) == 0 && access(bpath, F_OK) != 0) {
          char addr[160]; snprintf(addr, sizeof addr, "--address=unix:path=%s", bpath);
          char *db[] = { "/usr/bin/dbus-daemon", "--session", addr, "--nofork", "--nopidfile", NULL };
          pid_t dp = run(db);
          (void)dp;
          msleep(300);
        }
        /* Optional org.a11y.Bus stub: GTK's accessibility bridge calls
         * org.a11y.Bus.GetAddress synchronously with a 25 s timeout; the real
         * at-spi-bus-launcher is heavy/fragile under eOS, so a tiny stub
         * answers immediately and lets GTK disable accessibility. */
        if (access("/tmp/fake_a11y", X_OK) == 0) {
          char *a11[] = { "/tmp/fake_a11y", NULL };
          pid_t ap = run(a11);
          (void)ap;
          msleep(200);
        }
        /* Optional permissive org.gnome.SessionManager stub on the session
         * bus (gnome-shell's gnomeSession.js blocks on RegisterClient for
         * 120 s if no session manager is present). */
        if (access("/tmp/fake_session", X_OK) == 0) {
          char *fs[] = { "/tmp/fake_session", NULL };
          pid_t fp = run(fs);
          msleep(400);
          int fst = 0;
          int alive = (waitpid(fp, &fst, WNOHANG) == 0);
          printf("XLAUNCH_FAKE_SESSION pid=%d alive=%d\n", (int)fp, alive);
          fflush(stdout);
        }
      }
    }
    /* Wayland compositors that talk to logind/system D-Bus (gnome-shell,
     * kwin) need a system bus. Start a private permissive one when the
     * compositor asks for it (XLAUNCH_SYSTEM_BUS=1). */
    if (getenv("XLAUNCH_SYSTEM_BUS") && access("/usr/bin/dbus-daemon", X_OK) == 0) {
      FILE *bf = fopen("/tmp/sysbus.conf", "w");
      if (bf) {
        fputs("<busconfig><type>system</type>"
              "<listen>unix:path=/tmp/xf-sysbus</listen>"
              "<auth>EXTERNAL</auth>"
              "<policy context=\"default\">"
              "<allow user=\"*\"/><allow own=\"*\"/>"
              "<allow send_destination=\"*\" eavesdrop=\"true\"/>"
              "<allow eavesdrop=\"true\"/>"
              "</policy>"
              "<limit name=\"auth_timeout\">600000</limit>"
              "</busconfig>\n", bf);
        fclose(bf);
        char *sb[] = { "/usr/bin/dbus-daemon", "--config-file=/tmp/sysbus.conf", "--nofork", "--nopidfile", NULL };
        pid_t sp = run(sb);
        (void)sp;
        setenv("DBUS_SYSTEM_BUS_ADDRESS", "unix:path=/tmp/xf-sysbus", 1);
        msleep(300);
        /* Optional permissive logind stub (org.freedesktop.login1) for
         * compositors whose native backend takes DRM control via logind
         * (muffin/cinnamon-wayland). Needs libdbus-1.so.3 in the rootfs. */
        if (access("/tmp/fake_logind", X_OK) == 0) {
          char *lb[] = { "/tmp/fake_logind", NULL };
          pid_t lp = run(lb);
          (void)lp;
          msleep(300);
        }
        /* org.gnome.SessionManager is also looked up on the system bus by
         * some shell versions / GDM paths; start the stub there too. */
        if (access("/tmp/fake_session", X_OK) == 0) {
          char *fs2[] = { "/tmp/fake_session", "-S", NULL };
          pid_t fp2 = run(fs2);
          (void)fp2;
          msleep(200);
        }
        /* org.freedesktop.Accounts for treeland (deepin) UserModel. */
        if (access("/tmp/fake_accounts", X_OK) == 0) {
          char *fa[] = { "/tmp/fake_accounts", NULL };
          pid_t fp3 = run(fa);
          (void)fp3;
          msleep(200);
        }
      }
    }
    if (getenv("WAYLAND_SETUID")) { setgid(1000); setuid(1000); }
    const char *rt = getenv("XDG_RUNTIME_DIR");
    if (!rt || !rt[0]) { rt = "/tmp/wayland-run"; setenv("XDG_RUNTIME_DIR", rt, 1); }
    mkdir(rt, 0700);
    chmod(rt, 0700);
    /* labwc starts Xwayland, which needs a /tmp/.X11-unix directory with the
     * sticky bit set (01777). */
    mkdir("/tmp/.X11-unix", 0777);
    chmod("/tmp/.X11-unix", 01777);
    pid_t wp = run(comp_argv);
    printf("XLAUNCH_COMP_PID=%d\n", (int)wp); fflush(stdout);
    /* Wait for the compositor socket ($XDG_RUNTIME_DIR/wayland-*). */
    char sock[256] = {0};
    /* 5-zone concurrent cold start is slow (other zones share the CPU), so wait
     * up to 180 s for the compositor socket (was 30 s, which made zone d fail
     * intermittently under load). */
    for (int i = 0; i < 1800; i++) {
      DIR *dd = opendir(rt);
      if (dd) {
        struct dirent *de;
        while ((de = readdir(dd))) {
          if (strncmp(de->d_name, "wayland-", 8) == 0 && !strstr(de->d_name, ".lock")) {
            snprintf(sock, sizeof sock, "%s", de->d_name); break;
          }
        }
        closedir(dd);
      }
      if (sock[0]) break;
      if (getenv("XLAUNCH_ECHO_COMP") && (i % 20) == 0) {
        static int coff = 0;
        const char *cl = getenv("XLAUNCH_COMP_LOG");
        int cf = open(cl && cl[0] ? cl : "/tmp/comp.out", O_RDONLY);

        if (cf >= 0) {
          char cb[2048]; ssize_t cn = pread(cf, cb, sizeof cb - 1, coff); close(cf);
          if (cn > 0) {
            int st2 = 0, nl = 0;
            for (int k = 0; k < (int)cn; k++) {
              if (cb[k] == '\n') {
                int l = k - st2 + 1; if (l > 1000) l = 1000;
                printf("XLAUNCH_COMP[%s] %.*s", getenv("ZONE_ID") ? getenv("ZONE_ID") : "?", l, cb + st2);
                st2 = k + 1; nl = st2;
              }
            }
            if (nl == 0) {
              int l = (int)cn; if (l > 1000) l = 1000;
              printf("XLAUNCH_COMPRAW[%s] %.*s\n", getenv("ZONE_ID") ? getenv("ZONE_ID") : "?", l, cb);
              coff += cn;
            } else coff += nl;
            fflush(stdout);
          }
        }
      }
      int st = 0;
      if (waitpid(wp, &st, WNOHANG) == wp) {
        printf("XLAUNCH_COMP_EXITED st=%d\n", st);
        const char *cl = getenv("XLAUNCH_COMP_LOG");
        int cf = open(cl && cl[0] ? cl : "/tmp/comp.out", O_RDONLY);
        if (cf >= 0) { char b[2000]; ssize_t n = read(cf, b, sizeof b - 1); close(cf); if (n > 0) { b[n] = 0; printf("XLAUNCH_COMP_OUT %s\n", b); } }
        return 2;
      }
      msleep(100);
    }
    if (!sock[0]) { printf("XLAUNCH_NO_WAYLAND_SOCKET\n"); return 2; }
    setenv("WAYLAND_DISPLAY", sock, 1);
    printf("XLAUNCH_WAYLAND_SOCKET=%s\n", sock);
    msleep(300);
    {
      const char *sm = getenv("WAYLAND_SETMODE");
      if (sm && sm[0]) {
        static char smargs[128];
        strncpy(smargs, sm, sizeof smargs - 1); smargs[sizeof smargs - 1] = 0;
        char *sa[8]; int sn = 0;
        sa[sn++] = "/usr/bin/wlr-randr";
        char *tok = strtok(smargs, " ");
        while (tok && sn < 7) { sa[sn++] = tok; tok = strtok(NULL, " "); }
        sa[sn] = NULL;
        pid_t sp = run(sa);
        int sst = 0;
        for (int i = 0; i < 50; i++) {
          if (waitpid(sp, &sst, WNOHANG) == sp) break;
          msleep(100);
        }
        if (WIFEXITED(sst) && WEXITSTATUS(sst) == 0) printf("XLAUNCH_SETMODE_OK\n");
        else { printf("XLAUNCH_SETMODE_FAIL st=%d\n", sst); kill(sp, SIGKILL); waitpid(sp, NULL, 0); }
      }
    }
    const char *wcli = getenv("WAYLAND_CLIENT");
    char *wcli_argv[] = { (char *)((wcli && wcli[0]) ? wcli : client), NULL };
    pid_t cp = run(wcli_argv);
    if (getenv("WAYLAND_KEEP")) {
      /* Persistent Wayland desktop zone: keep compositor + screencopy client
       * alive for the host scanout switcher. */
      int ready_printed = 0;
      int comp_off = 0;
      int demo_off = 0;
      for (;;) {
        int kst = 0;
        if (!ready_printed) {
          int df = open("/tmp/demo.out", O_RDONLY);
          if (df >= 0) {
            char db[8192]; ssize_t dn = pread(df, db, sizeof db - 1, 0); close(df);
            if (dn > 0) {
              db[dn] = 0;
              /* Accept both the full "WL_KEEP_READY" and the tail "READY out="
               * (observed in mangowm: the leading bytes of some demo.out writes
               * can be missing, leaving "READY out=..." instead of
               * "WL_KEEP_READY out=..."). */
              if (strstr(db, "KEEP_READY") || strstr(db, "READY out=")) {
                printf("XLAUNCH_KEEP_READY z=%s\n", getenv("ZONE_ID") ? getenv("ZONE_ID") : "?");
                fflush(stdout);
                ready_printed = 1;
              }
            }
          }
        }
        if (getenv("XLAUNCH_ECHO_DEMO")) {
          int df = open("/tmp/demo.out", O_RDONLY);
          if (df >= 0) {
            char db[2048]; ssize_t dn = pread(df, db, sizeof db - 1, demo_off); close(df);
            if (dn > 0) {
              int st = 0, nl = 0;
              for (int i = 0; i < (int)dn; i++) {
                if (db[i] == '\n') {
                  int l = i - st + 1; if (l > 1000) l = 1000;
                  printf("XLAUNCH_DEMO[%s] %.*s", getenv("ZONE_ID") ? getenv("ZONE_ID") : "?", l, db + st);
                  st = i + 1; nl = st;
                }
              }
              demo_off += nl;
            }
          }
        }
        if (getenv("XLAUNCH_ECHO_COMP")) {
          const char *cl = getenv("XLAUNCH_COMP_LOG");
          int cf = open(cl && cl[0] ? cl : "/tmp/comp.out", O_RDONLY);
          if (cf >= 0) {
            char cb[2048]; ssize_t cn = pread(cf, cb, sizeof cb - 1, comp_off); close(cf);
            if (cn > 0) {
              int st = 0, nl = 0;
              for (int i = 0; i < (int)cn; i++) {
                if (cb[i] == '\n') {
                  int l = i - st + 1; if (l > 1000) l = 1000;
                  printf("XLAUNCH_COMP[%s] %.*s", getenv("ZONE_ID") ? getenv("ZONE_ID") : "?", l, cb + st);
                  st = i + 1; nl = st;
                }
              }
              comp_off += nl;
            }
          }
        }
        if (waitpid(cp, &kst, WNOHANG) == cp) {
          printf("XLAUNCH_KEEP_CLIENT_EXIT z=%s st=%d\n", getenv("ZONE_ID") ? getenv("ZONE_ID") : "?", kst);
          { const char *cl = getenv("XLAUNCH_COMP_LOG");
            int cf = open(cl && cl[0] ? cl : "/tmp/comp.out", O_RDONLY);
            if (cf >= 0) { char b[3000]; ssize_t n = read(cf, b, sizeof b - 1); close(cf);
              if (n > 0) { b[n] = 0; printf("XLAUNCH_COMP_OUT %s\n", b); } } }
          int df = open("/tmp/demo.out", O_RDONLY);
          if (df >= 0) { char b[1024]; ssize_t n = read(df, b, sizeof b - 1); close(df); if (n > 0) { b[n] = 0; printf("XLAUNCH_WL_DEMOOUT %s\n", b); } }
          break;
        }
        if (waitpid(wp, &kst, WNOHANG) == wp) {
          printf("XLAUNCH_KEEP_COMP_EXIT z=%s st=%d\n", getenv("ZONE_ID") ? getenv("ZONE_ID") : "?", kst);
          { const char *cl = getenv("XLAUNCH_COMP_LOG");
            int cf = open(cl && cl[0] ? cl : "/tmp/comp.out", O_RDONLY);
            if (cf >= 0) { char b[3000]; ssize_t n = read(cf, b, sizeof b - 1); close(cf);
              if (n > 0) { b[n] = 0; printf("XLAUNCH_COMP_OUT %s\n", b); } } }
          break;
        }
        msleep(500);
      }
      kill(cp, SIGKILL); waitpid(cp, NULL, 0);
      kill(wp, SIGKILL); waitpid(wp, NULL, 0);
      printf("XLAUNCH_DONE\n");
      return 1;
    }
    int st = 0;
    int client_done = 0;
    for (int i = 0; i < 300; i++) {
      if (waitpid(cp, &st, WNOHANG) == cp) { client_done = 1; break; }
      msleep(100);
    }
    if (!client_done) {
      printf("XLAUNCH_CLIENT_TIMEOUT\n");
      {
        int df = open("/tmp/demo.out", O_RDONLY);
        if (df >= 0) { char b[1024]; ssize_t n; printf("XLAUNCH_DEMOOUT_BEGIN\n"); while ((n = read(df, b, sizeof b)) > 0) { if (write(1, b, n) < 0) break; } close(df); printf("\nXLAUNCH_DEMOOUT_END\n"); }
      }
      kill(cp, SIGKILL); waitpid(cp, &st, 0);
    }
    printf("XLAUNCH_CLIENT_STATUS=%d t=%ldms\n", WIFEXITED(st) ? WEXITSTATUS(st) : -1, now_ms() - t0);
    int wst_placeholder = 0;
    int w_alive = waitpid(wp, &wst_placeholder, WNOHANG) == 0;
    printf("XLAUNCH_COMP_ALIVE=%d\n", w_alive);
    if (w_alive) { kill(wp, SIGKILL); waitpid(wp, NULL, 0); }
    {
      int df = open("/tmp/demo.out", O_RDONLY);
      if (df >= 0) { char b[512]; ssize_t n; printf("XLAUNCH_DEMOOUT_BEGIN\n"); while ((n = read(df, b, sizeof b)) > 0) { if (write(1, b, n) < 0) break; } close(df); printf("\nXLAUNCH_DEMOOUT_END\n"); }
    }
    /* Verify the Wayland client's screencopy pixel check in /tmp/demo.out. */
    int wl_bg = 0, wl_done = 0;
    {
      int df = open("/tmp/demo.out", O_RDONLY);
      if (df >= 0) {
        char lb[4096]; ssize_t n = read(df, lb, sizeof lb - 1); close(df);
        if (n < 0) n = 0; lb[n] = 0;
        if (strstr(lb, "WL_SCREENCOPY") && strstr(lb, "bg=1")) wl_bg = 1;
        if (strstr(lb, "WL_DONE")) wl_done = 1;
      }
    }
    printf("XLAUNCH_WL_CHECK bg=%d done=%d\n", wl_bg, wl_done);
    printf("XLAUNCH_DONE\n");
    return (WIFEXITED(st) && WEXITSTATUS(st) == 0 && wl_bg && wl_done) ? 0 : 1;
  }
  printf("XLAUNCH_START\n");
  pid_t xp = run(xorg_argv);
  /* Wait until Xorg reaches its main loop ("Initializing extension DRI2")
   * or exits. Xorg creates /tmp/.X11-unix/X0 at listen() time, before the
   * keyboard/input init completes, so the socket file alone is not enough. */
  int ready = 0, log_seen = 0, sz = 0;
  for (int i = 0; i < 2400; i++) {
    if (access("/tmp/.X11-unix/X0", F_OK) == 0) ready = 1;
    log_seen = log_has("Initializing extension DRI2", &sz);
    if (log_seen) break;
    int st = 0;
    if (waitpid(xp, &st, WNOHANG) == xp) { printf("XLAUNCH_XORG_EXITED st=%d\n", st); break; }
    msleep(100);
  }
  /* DRI2 init happens before input/keyboard init (xkbcomp via posix_spawn).
   * Wait until the server actually accepts a connection on the display
   * socket; that is the definitive "ready" signal. */
  int accepted = 0;
  for (int i = 0; i < 600 && log_seen; i++) {
    int s = socket(AF_UNIX, SOCK_STREAM, 0);
    if (s >= 0) {
      struct sockaddr_un a; memset(&a, 0, sizeof a); a.sun_family = AF_UNIX;
      strcpy(a.sun_path, "/tmp/.X11-unix/X0");
      if (connect(s, (struct sockaddr *)&a, sizeof a) == 0) { accepted = 1; close(s); break; }
      close(s);
    }
    msleep(100);
  }
  printf("XLAUNCH_READY sock=%d log=%d accepted=%d t=%ldms\n", ready, log_seen, accepted, now_ms() - t0);
  if (!ready || !log_seen || !accepted) { dump_log("FAIL"); return 2; }
  /* Xorg's accept loop opens before its evdev keyboard init finishes ("Using
   * input driver 'evdev' for 'kbd0'"). A WM started too early can fail to
   * open the display. Wait (bounded) for keyboard init to complete before
   * starting the WM. */
  if (getenv("X11_WM") && getenv("X11_WM")[0]) {
    for (int i = 0; i < 100; i++) {
      if (log_has("Using input driver 'evdev' for 'kbd0'", NULL)) break;
      int st = 0;
      if (waitpid(xp, &st, WNOHANG) == xp) break;
      msleep(100);
    }
    msleep(200);
  }
  /* Optional window manager (X11_WM=/usr/bin/twm): start it before the client
   * so the client's window is managed (reparented) by a real WM. */
  pid_t wmp = -1;
  const char *wm = getenv("X11_WM");
  if (wm && wm[0]) {
    /* X11_WM_ARGS: optional space-separated args for the WM (default twm -f). */
    static char argsbuf[256];
    char *wm_argv[8]; int n = 0;
    wm_argv[n++] = (char *)wm;
    const char *wa = getenv("X11_WM_ARGS");
    if (wa && wa[0]) {
      strncpy(argsbuf, wa, sizeof argsbuf - 1);
      argsbuf[sizeof argsbuf - 1] = 0;
      char *tok = strtok(argsbuf, " ");
      while (tok && n < 7) { wm_argv[n++] = tok; tok = strtok(NULL, " "); }
    } else if (strstr(wm, "twm")) {
      /* twm's default config path (/etc/X11/twm/system.twmrc) is not packaged
       * in the minimal rootfs: point it at our self-contained twmrc. */
      wm_argv[n++] = "-f";
      wm_argv[n++] = "/etc/X11/twmrc";
    }
    wm_argv[n] = NULL;
    wmp = run(wm_argv);
    printf("XLAUNCH_WM_PID=%d\n", (int)wmp);
    /* Wait for the WM to establish itself. A WM may exit immediately if it
     * raced Xorg finishing its keyboard/input setup (Xorg's accept loop opens
     * before the keyboard is configured; WM startup then fails to open the
     * display). Retry the WM up to 4 times while Xorg is still alive. */
    for (int attempt = 0; attempt < 4; attempt++) {
      int wst_early = 0;
      int exited = 0;
      int stable = 0;
      for (int i = 0; i < 40; i++) {
        if (waitpid(wmp, &wst_early, WNOHANG) == wmp) { exited = 1; break; }
        /* 400ms without exiting: assume the WM connected successfully */
        if (i >= 4) { stable = 1; break; }
        msleep(100);
      }
      if (!exited) break;
      printf("XLAUNCH_WM_EARLY_EXIT st=%d attempt=%d stable=%d\n", wst_early, attempt, stable);
      msleep(400);
      int sst = 0;
      if (waitpid(xp, &sst, WNOHANG) == xp) { printf("XLAUNCH_XORG_GONE st=%d\n", sst); wmp = -1; break; }
      wmp = run(wm_argv);
      printf("XLAUNCH_WM_PID=%d\n", (int)wmp);
    }
  }
  /* Optional panel/taskbar (X11_PANEL=/usr/bin/tint2): a real desktop panel
   * started after the WM, so its taskbar shows the WM-managed windows. */
  pid_t pp = -1;
  const char *panel = getenv("X11_PANEL");
  if (panel && panel[0]) {
    char *panel_argv[8]; int n = 0;
    panel_argv[n++] = (char *)panel;
    const char *pa = getenv("X11_PANEL_ARGS");
    if (pa && pa[0]) {
      static char pargs[256];
      strncpy(pargs, pa, sizeof pargs - 1);
      pargs[sizeof pargs - 1] = 0;
      char *tok = strtok(pargs, " ");
      while (tok && n < 7) { panel_argv[n++] = tok; tok = strtok(NULL, " "); }
    }
    panel_argv[n] = NULL;
    pp = run(panel_argv);
    printf("XLAUNCH_PANEL_PID=%d\n", (int)pp);
    msleep(600);
  }
  char *cli_argv[] = { (char *)client, NULL };
  if (getenv("X11_XFCE")) cli_argv[0] = getenv("X11_CHECK") ? getenv("X11_CHECK") : "/tmp/xfce_check";
  pid_t cp = run(cli_argv);
  if (getenv("X11_XFCE")) {
    /* Real Xfce desktop stack E2E: xfce_launch (passed as X11_WM) started
     * dbus/xfconfd/xfwm4/panel/xfdesktop/thunar/terminal; xfce_check is the
     * client and verifies the mapped Xfce windows + zone framebuffer itself. */
    int xst = 0;
    int xfce_ready = 0;
    long dbase = 0;
    for (int wi = 0; wi < 4500; wi++) {
      if (waitpid(cp, &xst, WNOHANG) == cp) break;
      int df = open("/tmp/demo.out", O_RDONLY);
      if (df >= 0) {
        char db[8192]; ssize_t dn = pread(df, db, sizeof db - 1, dbase); close(df);
        if (dn > 0) {
          db[dn] = 0;
          printf("XLAUNCH_DEMOOUT %s", db);
          fflush(stdout);
          dbase += dn;
          if (strstr(db, "KEEP_READY")) { xfce_ready = 1; break; }
        }
      }
      msleep(200);
    }
    if (xfce_ready && getenv("X11_KEEP")) {
      /* Keep the verified Xfce desktop (and the painted test window) mapped
       * for the host scanout switcher; echo the check log and stay until the
       * VM is stopped by the host. */
      {
        int df = open("/tmp/demo.out", O_RDONLY);
        if (df >= 0) { char b[512]; ssize_t n; printf("XLAUNCH_DEMOOUT_BEGIN\n"); while ((n = read(df, b, sizeof b)) > 0) { if (write(1, b, n) < 0) break; } close(df); printf("\nXLAUNCH_DEMOOUT_END\n"); }
      }
      if (getenv("XLAUNCH_ECHO_LOGS")) {
        const char *lfs[] = { "/tmp/panel.out", "/tmp/desktop.out", "/tmp/thunar.out", "/tmp/terminal.out", "/tmp/wm.out", "/tmp/xfconfd.log", "/tmp/comp.out", "/root/.e-log.log", NULL };
        for (int li = 0; lfs[li]; li++) {
          int lf = open(lfs[li], O_RDONLY);
          if (lf < 0) continue;
          char b[512]; ssize_t n; int tot = 0;
          printf("XLAUNCH_LOG %s BEGIN\n", lfs[li]);
          while ((n = read(lf, b, sizeof b)) > 0 && tot < 800) { if (write(1, b, n) < 0) break; tot += (int)n; }
          close(lf);
          printf("\nXLAUNCH_LOG %s END\n", lfs[li]);
        }
      }
      printf("XLAUNCH_KEEP_READY z=%s\n", getenv("ZONE_ID") ? getenv("ZONE_ID") : "?");
      fflush(stdout);
      for (;;) msleep(1000);
    }
    printf("XLAUNCH_XFCE_CLIENT_DONE st=%d\n", xst);
    {
      int rf = open("/tmp/xfce_result.txt", O_RDONLY);
      if (rf >= 0) { char b[256]; ssize_t n = read(rf, b, sizeof b - 1); close(rf); if (n > 0) { b[n] = 0; printf("XLAUNCH_XFCE_RESULT %s", b); } }
      else printf("XLAUNCH_XFCE_RESULT (missing)\n");
    }
    {
      int df = open("/tmp/demo.out", O_RDONLY);
      if (df >= 0) { char b[4096]; ssize_t n; printf("XLAUNCH_DEMOOUT_BEGIN\n"); while ((n = read(df, b, sizeof b)) > 0) { if (write(1, b, n) < 0) break; } close(df); printf("\nXLAUNCH_DEMOOUT_END\n"); }
    }
    if (getenv("XLAUNCH_ECHO_LOGS")) {
      const char *lfs[] = { "/tmp/panel.out", "/tmp/desktop.out", "/tmp/thunar.out", "/tmp/terminal.out", "/tmp/wm.out", "/tmp/xfconfd.log", "/tmp/comp.out", "/root/.e-log.log", NULL };
      for (int li = 0; lfs[li]; li++) {
        int lf = open(lfs[li], O_RDONLY);
        if (lf < 0) continue;
        char b[512]; ssize_t n; int tot = 0;
        printf("XLAUNCH_LOG %s BEGIN\n", lfs[li]);
        while ((n = read(lf, b, sizeof b)) > 0 && tot < 800) { if (write(1, b, n) < 0) break; tot += (int)n; }
        close(lf);
        printf("\nXLAUNCH_LOG %s END\n", lfs[li]);
      }
    }
    if (wmp > 0) {
      int wst = 0;
      int w_alive = waitpid(wmp, &wst, WNOHANG) == 0;
      printf("XLAUNCH_WM_ALIVE=%d\n", w_alive);
      if (w_alive) { kill(-wmp, SIGKILL); waitpid(wmp, &wst, 0); }
      printf("XLAUNCH_WM_STATUS=%d\n", WIFEXITED(wst) ? WEXITSTATUS(wst) : -WTERMSIG(wst));
    }
    kill(xp, SIGKILL); waitpid(xp, NULL, 0);
    printf("XLAUNCH_CLIENT_STATUS=%d t=%ldms\n", WIFEXITED(xst) ? WEXITSTATUS(xst) : -1, now_ms() - t0);
    printf("XLAUNCH_DONE\n");
    return (WIFEXITED(xst) && WEXITSTATUS(xst) == 0) ? 0 : 1;
  }
  if (getenv("X11_KEEP")) {
    /* Persistent desktop mode: the client paints a full-screen zone colour and
     * stays mapped; the launcher keeps Xorg + WM + client alive for the host
     * scanout switcher (the host stops the whole VM when it is done). */
    int ready_printed = 0;
    int keep_client_exit = 0;
    static char seen_demo[4096]; int seen_n = 0;
    int loop_n = 0;
    for (;;) {
      int st0 = 0;
      {
        int df = open("/tmp/demo.out", O_RDONLY);
        if (df >= 0) {
          char db[2048]; ssize_t dn = read(df, db, sizeof db - 1); close(df);
          if (dn > 0) { db[dn] = 0;
            if (!ready_printed && strstr(db, "KEEP_READY")) {
              printf("XLAUNCH_KEEP_READY z=%s\n", getenv("ZONE_ID") ? getenv("ZONE_ID") : "?");
              ready_printed = 1;
            }
            /* echo any complete new lines of the client log when requested */
            if (getenv("XLAUNCH_ECHO_DEMO") && (int)dn > seen_n) {
              int start = seen_n;
              for (int i = seen_n; i < (int)dn; i++) {
                if (db[i] == '\n') {
                  int l = i - start + 1; if (l > 1000) l = 1000;
                  printf("XLAUNCH_DEMO[%s] %.*s", getenv("ZONE_ID") ? getenv("ZONE_ID") : "?", l, db + start);
                  start = i + 1;
                }
              }
              seen_n = start; /* only consume complete lines */
              if (seen_n > (int)sizeof seen_demo - 2048) seen_n = 0;
            }
          }
        }
      }
      if (waitpid(cp, &st0, WNOHANG) == cp) {
        printf("XLAUNCH_KEEP_CLIENT_EXIT z=%s st=%d\n", getenv("ZONE_ID") ? getenv("ZONE_ID") : "?", st0);
        keep_client_exit = st0;
        break;
      }
      if (wmp > 0 && waitpid(wmp, &st0, WNOHANG) == wmp) {
        printf("XLAUNCH_KEEP_WM_EXIT z=%s st=%d\n", getenv("ZONE_ID") ? getenv("ZONE_ID") : "?", st0);
        break;
      }
      /* Echo new compositor output lines in KEEP mode (debug aid). */
      if (getenv("XLAUNCH_ECHO_COMP")) {
        static int comp_off = 0;
        int cf = open("/tmp/comp.out", O_RDONLY);
        if (cf >= 0) {
          char cb[2048]; ssize_t cn = pread(cf, cb, sizeof cb - 1, comp_off); close(cf);
          if (cn > 0) {
            comp_off += (int)cn;
            while (cn > 0 && cb[cn-1] != '\n') cn--;
            int st = 0;
            for (int i = 0; i < (int)cn; i++) {
              if (cb[i] == '\n') {
                int l = i - st + 1; if (l > 1000) l = 1000;
                printf("XLAUNCH_COMP[%s] %.*s", getenv("ZONE_ID") ? getenv("ZONE_ID") : "?", l, cb + st);
                st = i + 1;
              }
            }
            comp_off -= ((int)cn - st);
          }
        }
      }
      if (getenv("XLAUNCH_ECHO_WM") && ++loop_n % 20 == 0) {
        int wf = open("/tmp/wm.out", O_RDONLY);
        if (wf >= 0) {
          char b[400]; ssize_t n = read(wf, b, sizeof b - 1); close(wf);
          if (n > 0) { b[n] = 0; printf("XLAUNCH_WMT[%s] %s\n", getenv("ZONE_ID") ? getenv("ZONE_ID") : "?", b); }
        }
      }
      msleep(500);
    }
    if (wmp > 0) { kill(wmp, SIGTERM); msleep(200); kill(wmp, SIGKILL); waitpid(wmp, NULL, 0); }
    kill(xp, SIGKILL); waitpid(xp, NULL, 0);
    printf("XLAUNCH_DONE\n");
    if (getenv("X11_KEEP_EXIT_STATUS") && WIFEXITED(keep_client_exit))
      return WEXITSTATUS(keep_client_exit);
    return 1;
  }
  if (getenv("X11_MULTI")) {
    /* Multi-window E2E: the external injector script drives the WM (focus,
     * drag, Alt+Tab, maximize, close); the client exits when both windows are
     * closed. No framebuffer snapshot/freeze here. */
    int st = 0;
    waitpid(cp, &st, 0);
    printf("XLAUNCH_CLIENT_STATUS=%d t=%ldms\n", WIFEXITED(st) ? WEXITSTATUS(st) : -1, now_ms() - t0);
    kill(xp, SIGKILL);
    waitpid(xp, NULL, 0);
    if (pp > 0) {
      int pst = 0;
      int p_alive = waitpid(pp, &pst, WNOHANG) == 0;
      printf("XLAUNCH_PANEL_ALIVE=%d\n", p_alive);
      if (p_alive) { kill(pp, SIGKILL); waitpid(pp, &pst, 0); }
      printf("XLAUNCH_PANEL_STATUS=%d\n", WIFEXITED(pst) ? WEXITSTATUS(pst) : -WTERMSIG(pst));
    }
    if (wmp > 0) {
      int wst = 0;
      int w_alive = waitpid(wmp, &wst, WNOHANG) == 0;
      printf("XLAUNCH_WM_ALIVE=%d\n", w_alive);
      if (w_alive) { kill(wmp, SIGKILL); waitpid(wmp, &wst, 0); }
      printf("XLAUNCH_WM_STATUS=%d\n", WIFEXITED(wst) ? WEXITSTATUS(wst) : -WTERMSIG(wst));
    }
    /* Verify the real-WM behaviours from the client's event log in-guest and
     * print only compact markers (long serial bursts can lose bytes). */
    int v_frame = 0, v_focus1 = 0, v_focus2 = 0, v_closed1 = 0, v_closed2 = 0;
    int v_moved = 0, v_max = 0, v_init1x = -1, v_init1y = -1;
    {
      int df = open("/tmp/demo.out", O_RDONLY);
      if (df >= 0) {
        static char lb[8192]; ssize_t n = read(df, lb, sizeof lb - 1); close(df);
        if (n < 0) n = 0; lb[n] = 0;
        char *p = lb;
        while (p && *p) {
          char *nl = strchr(p, '\n'); if (nl) *nl = 0;
          if (strncmp(p, "FRAME w1", 8) == 0 || strncmp(p, "FRAME w2", 8) == 0) v_frame++;
          else if (strncmp(p, "FOCUS w1", 8) == 0) v_focus1++;
          else if (strncmp(p, "FOCUS w2", 8) == 0) v_focus2++;
          else if (strncmp(p, "CLOSED w1", 9) == 0) v_closed1++;
          else if (strncmp(p, "CLOSED w2", 9) == 0) v_closed2++;
          else if (strncmp(p, "GEOM w1 x=", 10) == 0) {
            int gx = -1, gy = -1, gw = -1, gh = -1;
            if (sscanf(p, "GEOM w1 x=%d y=%d w=%d h=%d", &gx, &gy, &gw, &gh) == 4) {
              if (v_init1x < 0) { v_init1x = gx; v_init1y = gy; }
              else if (gx != v_init1x || gy != v_init1y) v_moved = 1;
            }
          } else if (strncmp(p, "GEOM w2 x=", 10) == 0) {
            int gx = -1, gy = -1, gw = -1, gh = -1;
            if (sscanf(p, "GEOM w2 x=%d y=%d w=%d h=%d", &gx, &gy, &gw, &gh) == 4) {
              if (gw >= 120 && gh >= 75) v_max = 1;
            }
          }
          p = nl ? nl + 1 : NULL;
        }
      }
    }
    printf("XLAUNCH_MULTI frame=%d f1=%d f2=%d c1=%d c2=%d mv=%d mx=%d\n",
           v_frame, v_focus1, v_focus2, v_closed1, v_closed2, v_moved, v_max);
    int multi_ok = WIFEXITED(st) && WEXITSTATUS(st) == 0
      && v_frame >= 2 && v_focus1 > 0 && v_focus2 > 0
      && v_closed1 > 0 && v_closed2 > 0 && v_moved && v_max;
    if (getenv("X11_I3")) {
      /* i3 tiling WM: windows are tiled (not draggable), focus cycles with
       * Mod1+Left/Right, fullscreen toggles with Mod1+f, close with
       * Mod1+Shift+q. No titlebar drag/maximize-button semantics. */
      multi_ok = WIFEXITED(st) && WEXITSTATUS(st) == 0
        && v_frame >= 2 && v_focus1 >= 2 && v_focus2 >= 2
        && v_closed1 > 0 && v_closed2 > 0 && v_max;
      printf("XLAUNCH_I3_CHECK f1=%d f2=%d c1=%d c2=%d mx=%d ok=%d\n",
             v_focus1, v_focus2, v_closed1, v_closed2, v_max, multi_ok);
    }
    if (getenv("X11_PANEL")) {
      /* Panel E2E: clicking the tint2 taskbar items must switch the active
       * window back and forth, so focus must change at least twice after the
       * initial focus (f1>=2 and f2>=2 with 3 panel clicks alternating). */
      multi_ok = WIFEXITED(st) && WEXITSTATUS(st) == 0
        && v_frame >= 2 && v_focus1 >= 2 && v_focus2 >= 2;
      printf("XLAUNCH_PANEL_CHECK f1=%d f2=%d ok=%d\n", v_focus1, v_focus2, multi_ok);
    }
    printf("XLAUNCH_DONE\n");
    return multi_ok ? 0 : 1;
  }
  /* While the client still has its window mapped (it pauses briefly after
   * printing X11_DEMO_OK), snapshot the zone framebuffer via /dev/fb0. After
   * the client disconnects, the WM repaints the desktop and overwrites it. */
  int fb_bg = 0, fb_fg = 0;
  const char *zid = getenv("ZONE_ID");
  unsigned int want_bg = (zid && zid[0] == 'b') ? 0x0000ffu : 0x00ff00u;
  unsigned int want_fg = (zid && zid[0] == 'b') ? 0xffffffu : 0xff0000u;
  for (int i = 0; i < 1200; i++) {
    int demo_ok = 0;
    {
      int df0 = open("/tmp/demo.out", O_RDONLY);
      if (df0 >= 0) {
        char db[1024]; ssize_t dn = read(df0, db, sizeof db - 1);
        close(df0);
        if (dn > 0) { db[dn] = 0; if (strstr(db, "X11_DEMO_OK")) demo_ok = 1; }
      }
    }
    if (demo_ok) {
      /* The client printed X11_DEMO_OK after requesting its final paint, but
       * Xorg may not have processed that request yet. Wait until BOTH zone
       * colours are visible in /dev/fb0 BEFORE freezing WM/Xorg, otherwise a
       * SIGSTOP can land between the background and foreground fills and the
       * framebuffer snapshot would miss the painted rectangle. Then freeze
       * the WM and the X server so the pixels stay in the zone fb after the
       * client is torn down; the parent launcher verifies the framebuffer
       * after this guest exits. */
      for (int t = 0; t < 60; t++) {
        fb_bg = 0; fb_fg = 0;
        int fb = open("/dev/fb0", O_RDONLY);
        if (fb >= 0) {
          unsigned char buf[128 * 96 * 4];
          ssize_t r = pread(fb, buf, sizeof buf, 0);
          for (ssize_t k = 0; k + 4 <= r; k += 4) {
            unsigned int v = buf[k] | (buf[k+1] << 8) | (buf[k+2] << 16);
            if (v == want_bg) fb_bg = 1;
            if (v == want_fg) fb_fg = 1;
          }
          close(fb);
        }
        if (fb_bg && fb_fg) break;
        msleep(50);
      }
      int pre_bg = fb_bg, pre_fg = fb_fg;
      if (wmp > 0) {
        if ((strstr(getenv("X11_WM") ? getenv("X11_WM") : "", "xfwm_launch") || strstr(getenv("X11_WM") ? getenv("X11_WM") : "", "xfce_launch"))) kill(-wmp, SIGSTOP);
        else kill(wmp, SIGSTOP);
      }
      kill(xp, SIGSTOP);
      msleep(120);
      /* Re-read after the freeze, OR-ing with the pre-freeze observation so a
       * partially-completed paint can never erase a colour that was already
       * present. */
      {
        fb_bg = pre_bg; fb_fg = pre_fg;
        int fb = open("/dev/fb0", O_RDONLY);
        if (fb >= 0) {
          unsigned char buf[128 * 96 * 4];
          ssize_t r = pread(fb, buf, sizeof buf, 0);
          for (ssize_t k = 0; k + 4 <= r; k += 4) {
            unsigned int v = buf[k] | (buf[k+1] << 8) | (buf[k+2] << 16);
            if (v == want_bg) fb_bg = 1;
            if (v == want_fg) fb_fg = 1;
          }
          close(fb);
        }
      }
      break;
    }
    int wst0 = 0;
    if (waitpid(cp, &wst0, WNOHANG) == cp) { break; }
    msleep(50);
  }
  /* The demo is still mapped (client pauses after X11_DEMO_OK) and the WM was
   * frozen with SIGSTOP so it cannot repaint the desktop over it. Now reap the
   * client, then stop the X server (SIGKILL: a graceful SIGTERM runs Xorg's
   * CloseScreen/fbdev restore, which can clear the zone framebuffer). */
  int st = 0;
  kill(cp, SIGKILL);
  waitpid(cp, &st, 0);
  kill(xp, SIGKILL);
  waitpid(xp, NULL, 0);
  printf("XLAUNCH_FB bg=%d fg=%d\n", fb_bg, fb_fg);
  printf("XLAUNCH_CLIENT_STATUS=%d t=%ldms\n", WIFEXITED(st) ? WEXITSTATUS(st) : -1, now_ms() - t0);
  if (wmp > 0) {
    int wst = 0;
    /* WM should still be alive while the client runs; if it exited early say so. */
    int w_alive = waitpid(wmp, &wst, WNOHANG) == 0;
    printf("XLAUNCH_WM_ALIVE=%d\n", w_alive);
    if (w_alive) {
      if (strstr(wm, "xfwm_launch") || strstr(wm, "xfce_launch")) kill(-wmp, SIGKILL); else kill(wmp, SIGKILL);
      waitpid(wmp, &wst, 0);
    }
    printf("XLAUNCH_WM_STATUS=%d\n", WIFEXITED(wst) ? WEXITSTATUS(wst) : -WTERMSIG(wst));
    {
      int wf = open("/tmp/wm.out", O_RDONLY);
      if (wf >= 0) { char b[512]; ssize_t n; int total = 0; printf("XLAUNCH_WMLOG_BEGIN\n"); while ((n = read(wf, b, sizeof b)) > 0) { if (write(1, b, n) < 0) break; total += n; if (total > 4096) break; } close(wf); printf("\nXLAUNCH_WMLOG_END\n"); }
    }
  }
  if (!(WIFEXITED(st) && WEXITSTATUS(st) == 0)) dump_log("CLIENTFAIL");
  {
    int df = open("/tmp/demo.out", O_RDONLY);
    if (df >= 0) { char b[512]; ssize_t n; printf("XLAUNCH_DEMOOUT_BEGIN\n"); while ((n = read(df, b, sizeof b)) > 0) { if (write(1, b, n) < 0) break; } close(df); printf("\nXLAUNCH_DEMOOUT_END\n"); }
  }
  printf("XLAUNCH_DONE\n");
  return (WIFEXITED(st) && WEXITSTATUS(st) == 0 && fb_bg && fb_fg) ? 0 : 1;
}
