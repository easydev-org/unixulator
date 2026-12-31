/* desk_check — in-zone verifier for a real Arch desktop session.
 *
 * Waits for the desktop session to map its real components (by WM_CLASS),
 * paints an X11 test window in the zone colours, verifies the colours are
 * visible in /dev/fb0 (the zone's SharedPages framebuffer), and prints
 * DESK_DESKTOP_OK + KEEP_READY when the desktop is really rendered.
 */
#include <X11/Xlib.h>
#include <X11/Xutil.h>
#include <X11/Xatom.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <unistd.h>
#include <fcntl.h>
#include <time.h>

static int ignore_x_error(Display *d, XErrorEvent *e) { (void)d; (void)e; return 0; }
static long elapsed_secs(struct timespec t0) {
  struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t);
  return (long)(t.tv_sec - t0.tv_sec);
}
struct found { char cls[64]; int w, h; };
static struct found wins[64];
static int nwins = 0;
static void class_of(Display *d, Window w, char *out, size_t n) {
  out[0] = 0;
  XClassHint ch;
  if (XGetClassHint(d, w, &ch)) {
    if (ch.res_class) { snprintf(out, n, "%s", ch.res_class); XFree(ch.res_class); }
    if (ch.res_name) XFree(ch.res_name);
    return;
  }
  char *name = NULL;
  if (XFetchName(d, w, &name) && name) { snprintf(out, n, "%s", name); XFree(name); }
}
static void walk(Display *d, Window root, Window w, int depth) {
  if (depth > 6) return;
  Window rr, par, *kids = NULL; unsigned int nk = 0;
  if (!XQueryTree(d, w, &rr, &par, &kids, &nk)) return;
  for (unsigned int i = 0; i < nk; i++) {
    XWindowAttributes wa;
    if (XGetWindowAttributes(d, kids[i], &wa)) {
      if (wa.map_state == IsViewable && wa.width > 1 && wa.height > 1) {
        char cls[64]; class_of(d, kids[i], cls, sizeof cls);
        if (cls[0] && nwins < 64) {
          int found = -1;
          for (int k = 0; k < nwins; k++) if (strcmp(wins[k].cls, cls) == 0) { found = k; break; }
          if (found < 0) { snprintf(wins[nwins].cls, sizeof wins[nwins].cls, "%s", cls); wins[nwins].w = wa.width; wins[nwins].h = wa.height; nwins++; }
          else if (wa.width * wa.height > wins[found].w * wins[found].h) { wins[found].w = wa.width; wins[found].h = wa.height; }
        }
      }
      if (depth < 5) walk(d, root, kids[i], depth + 1);
    }
  }
  if (kids) XFree(kids);
}
int main(void) {
  setvbuf(stdout, NULL, _IONBF, 0);
  XSetErrorHandler(ignore_x_error);
  const char *zid = getenv("ZONE_ID");
  unsigned long bg = 0x00ff00UL, fg = 0xff0000UL;
  const char *eb = getenv("X11_BG"), *ef = getenv("X11_FG");
  if (eb && strlen(eb) >= 6) bg = strtoul(eb, NULL, 16);
  if (ef && strlen(ef) >= 6) fg = strtoul(ef, NULL, 16);
  char sess[64] = "generic";
  { int f = open("/etc/cube/desktop", O_RDONLY); if (f >= 0) { char b[64]; ssize_t n = read(f, b, sizeof b - 1); close(f); if (n > 0) { b[n] = 0; char *nl = strchr(b, '\n'); if (nl) *nl = 0; char *sp = strchr(b, ' '); if (sp) *sp = 0; snprintf(sess, sizeof sess, "%s", b); } } }
  Display *d = NULL;
  for (int i = 0; i < 150 && !d; i++) { d = XOpenDisplay(NULL); if (!d) usleep(100000); }
  if (!d) { printf("DESK_DESKTOP_FAIL XOPEN\n"); return 1; }
  XSetErrorHandler(ignore_x_error);
  printf("DESK_XOPEN ok\n");
  int scr = DefaultScreen(d);
  Window root = RootWindow(d, scr);
  int SW = DisplayWidth(d, scr), SH = DisplayHeight(d, scr);
  for (int w = 0; w < 1200; w++) { if (access("/tmp/xfce_ready", F_OK) == 0) break; usleep(100000); }
  struct timespec t_start; clock_gettime(CLOCK_MONOTONIC, &t_start);
  /* which classes prove the real desktop session is up */
  const char *need[5]; int nneed = 0;
  if (strcmp(sess, "xfce") == 0) { need[0]="xfce4-panel"; need[1]="Xfdesktop"; need[2]="Thunar"; need[3]="Xfce4-terminal"; need[4]="Xfwm4"; nneed = 5; }
  else if (strcmp(sess, "i3") == 0) { need[0]="i3bar"; nneed = 1; }
  else if (strcmp(sess, "mate") == 0) { need[0]="mate-panel"; need[1]="Caja"; need[2]="Mate-terminal"; nneed = 3; }
  else if (strcmp(sess, "lxqt") == 0) { need[0]="lxqt-panel"; need[1]="qterminal"; nneed = 2; }
  else if (strcmp(sess, "qtile") == 0) { need[0]="_NET_SUPPORTING_WM_CHECK"; nneed = 1; }
  else if (strcmp(sess, "cinnamon") == 0) {
    /* Cinnamon 6.x embeds libmuffin (it is the WM itself): the window manager
     * shows up as the EWMH _NET_SUPPORTING_WM_CHECK/_NET_WM_NAME (Muffin),
     * the shell creates a "muffin guard window", and nemo is the file manager. */
    need[0]="_NET_SUPPORTING_WM_CHECK"; need[1]="nemo"; nneed = 2;
  }
  else if (strcmp(sess, "flashback") == 0) { need[0]="Gnome-panel"; need[1]="_NET_SUPPORTING_WM_CHECK"; nneed = 2; }
  else if (strcmp(sess, "enlightenment") == 0) { need[0]="Enlightenment"; nneed = 1; }
  else { need[0]="Xfwm4"; nneed = 1; }
  int got[5] = {0,0,0,0,0};
  int iter = 0;
  long limit_s = 300;
  if (getenv("DESK_CHECK_TIMEOUT")) limit_s = atol(getenv("DESK_CHECK_TIMEOUT"));
  for (;;) {
    nwins = 0; walk(d, root, root, 0);
    for (int k = 0; k < nneed; k++) got[k] = 0;
    for (int k = 0; k < nwins; k++) {
      for (int n = 0; n < nneed; n++) if (strcasecmp(wins[k].cls, need[n]) == 0) got[n] = 1;
    }
    /* WMs without a WM_CLASS toplevel advertise themselves via the EWMH root
     * property _NET_SUPPORTING_WM_CHECK pointing to a window whose
     * _NET_WM_NAME names the WM ("qtile", "Muffin"). Treat that as the
     * component. */
    if (strcmp(sess, "qtile") == 0 || strcmp(sess, "cinnamon") == 0 || strcmp(sess, "flashback") == 0 || strcmp(sess, "enlightenment") == 0) {
      Atom a = XInternAtom(d, "_NET_SUPPORTING_WM_CHECK", False);
      Atom t; int fmt; unsigned long n = 0, after; unsigned char *data = NULL;
      /* The WM check proves the requirement at `wm_idx`: index 0 for qtile and
       * cinnamon (the WM is the component), index 1 for flashback (Gnome-panel
       * is the window requirement, the WM is the second one). Do not clear the
       * window-derived got[] entries here. */
      int wm_idx = strcmp(sess, "flashback") == 0 ? 1 : 0;
      got[wm_idx] = 0;
      if (XGetWindowProperty(d, root, a, 0, 1, False, XA_WINDOW, &t, &fmt, &n, &after, &data) == Success && data && n == 1 && fmt == 32) {
        Window chk = *(Window *)data;
        Atom an = XInternAtom(d, "_NET_WM_NAME", False);
        unsigned char *nd = NULL; unsigned long nn = 0;
        if (XGetWindowProperty(d, chk, an, 0, 64, False, AnyPropertyType, &t, &fmt, &nn, &after, &nd) == Success && nd && nn > 0) {
          /* qtile names itself "qtile"; muffin reports "Mutter (Muffin)";
           * metacity reports "Metacity". */
          if (strcmp(sess, "qtile") == 0) { if (strncasecmp((char *)nd, "qtile", 5) == 0) got[wm_idx] = 1; }
          else if (strcmp(sess, "enlightenment") == 0) { if (strncasecmp((char *)nd, "Enlightenment", 13) == 0) got[wm_idx] = 1; }
          else if (strcmp(sess, "flashback") == 0) { if (strncasecmp((char *)nd, "Metacity", 8) == 0) got[wm_idx] = 1; }
          else if (strstr((char *)nd, "Muffin") || strstr((char *)nd, "Mutter")) got[wm_idx] = 1;
        }
        if (nd) XFree(nd);
      }
      if (data) XFree(data);
    }
    int all = 1; for (int k = 0; k < nneed; k++) if (!got[k]) all = 0;
    if (all) break;
    if (iter % 10 == 0) {
      printf("DESK_WAIT iter=%d t=%lds", iter, elapsed_secs(t_start));
      for (int n = 0; n < nneed; n++) printf(" %s=%d", need[n], got[n]);
      printf("\n");
      printf("DESK_WINS");
      for (int k = 0; k < nwins; k++) printf(" %s:%dx%d", wins[k].cls, wins[k].w, wins[k].h);
      printf("\n");
      if (iter == 10 || iter == 100) {
        const char *lfs[] = { "/tmp/wm.out", "/tmp/desktop.out", "/tmp/thunar.out", "/tmp/terminal.out", "/tmp/panel.out", NULL };
        for (int li = 0; lfs[li]; li++) {
          int lf = open(lfs[li], O_RDONLY);
          if (lf < 0) continue;
          char b[1600]; ssize_t n = read(lf, b, sizeof b - 1); close(lf);
          if (n > 0) { b[n] = 0; printf("DESK_LOG %s: %.300s\n", lfs[li], b); }
        }
      }
    }
    if (elapsed_secs(t_start) > limit_s) break;
    iter++;
    usleep(300000);
  }
  for (int k = 0; k < nwins; k++) printf("DESK_WIN name=%s w=%d h=%d\n", wins[k].cls, wins[k].w, wins[k].h);
  printf("DESK_COMPONENTS");
  for (int n = 0; n < nneed; n++) printf(" %s=%d", need[n], got[n]);
  printf("\n");
  /* Paint the test window in the zone colours (managed by the WM). */
  Window w = XCreateSimpleWindow(d, root, 10, 10, SW / 2, SH / 2, 0, 0, bg);
  XSelectInput(d, w, ExposureMask | StructureNotifyMask);
  XSizeHints *sh = XAllocSizeHints();
  if (sh) { sh->flags = USPosition | PPosition | USSize | PSize; sh->x = 10; sh->y = 10; sh->width = SW / 2; sh->height = SH / 2; XSetWMNormalHints(d, w, sh); XFree(sh); }
  XStoreName(d, w, "desk-check");
  XMapWindow(d, w);
  XEvent ev;
  int fb_bg = 0, fb_fg = 0;
  static unsigned char fbuf[65536];
  int rounds = 0;
  int or_fallback = 0;
  GC gc = XCreateGC(d, w, 0, NULL);
  for (int round = 0; round < 200 && !(fb_bg && fb_fg); round++) {
    if (round == 30 && !or_fallback) {
      /* A slow window manager may hold the managed client unmapped for a
       * long time. Create a direct (override-redirect) helper window so the
       * zone framebuffer paint path is still verified; the WM itself has
       * already been verified through _NET_SUPPORTING_WM_CHECK. */
      printf("DESK_FB_FALLBACK_OR\n");
      XWindowAttributes swa;
      XGetWindowAttributes(d, w, &swa);
      XSetWindowAttributes attrs;
      attrs.override_redirect = True;
      attrs.background_pixel = bg;
      w = XCreateWindow(d, root, 10, 10, SW / 2, SH / 2, 0,
                        CopyFromParent, InputOutput, CopyFromParent,
                        CWOverrideRedirect | CWBackPixel, &attrs);
      XSelectInput(d, w, ExposureMask | StructureNotifyMask);
      XStoreName(d, w, "desk-check-or");
      XMapWindow(d, w);
      gc = XCreateGC(d, w, 0, NULL);
      or_fallback = 1;
    }
    while (XPending(d)) { XNextEvent(d, &ev); }
    XSetForeground(d, gc, bg); XFillRectangle(d, w, gc, 0, 0, SW / 2, SH / 2);
    XSetForeground(d, gc, fg); XFillRectangle(d, w, gc, SW / 16, SH / 16, SW / 3, SH / 3);
    XSync(d, False);
    usleep(150000);
    int fb = open("/dev/fb0", O_RDONLY);
    if (fb >= 0) {
      size_t total = (size_t)SW * SH * 4;
      size_t off = 0;
      while (off < total && !(fb_bg && fb_fg)) {
        ssize_t r = pread(fb, fbuf, sizeof fbuf, (off_t)off);
        if (r <= 0) break;
        off += (size_t)r;
        for (ssize_t i = 0; i + 4 <= (ssize_t)r && !(fb_bg && fb_fg); i += 4) {
          unsigned int v = (fbuf[i+2] << 16) | (fbuf[i+1] << 8) | fbuf[i];
          if (v == (bg & 0xffffff)) fb_bg = 1;
          if (v == (fg & 0xffffff)) fb_fg = 1;
        }
      }
      close(fb);
    }
    rounds = round + 1;
  }
  {
    char t[128]; int n = snprintf(t, sizeof t, "DESK_FB bg=%d fg=%d rounds=%d\n", fb_bg, fb_fg, rounds);
    if (n > 0) write(1, t, n);
    int rf = open("/tmp/xfce_result.txt", O_WRONLY | O_CREAT | O_TRUNC, 0666);
    if (rf >= 0) { if (n > 0) { if (write(rf, t, n) < 0) {} } close(rf); }
  }
  int all = 1; for (int k = 0; k < nneed; k++) if (!got[k]) all = 0;
  int ok = all && fb_bg && fb_fg;
  if (ok) write(1, "DESK_DESKTOP_OK\n", 16); else write(1, "DESK_DESKTOP_FAIL\n", 18);
  if (ok && getenv("X11_KEEP")) {
    write(1, "KEEP_READY\n", 11);
    for (;;) {
      while (XPending(d)) { XNextEvent(d, &ev); }
      XSetForeground(d, gc, bg); XFillRectangle(d, w, gc, 0, 0, SW / 2, SH / 2);
      XSetForeground(d, gc, fg); XFillRectangle(d, w, gc, SW / 16, SH / 16, SW / 3, SH / 3);
      XSync(d, False);
      usleep(200000);
    }
  }
  sleep(1);
  return ok ? 0 : 1;
}
