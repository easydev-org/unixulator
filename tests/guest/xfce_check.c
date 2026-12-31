/* xfce_check — in-zone verifier for the real Xfce desktop stack.
 *
 * Runs as the zone's X11 client after xfwm4/xfce4-panel/xfdesktop/thunar/
 * xfce4-terminal have been started by /tmp/xfce_launch. It:
 *   1. enumerates the X11 window tree and records the mapped windows of the
 *      real Xfce components (panel, desktop, Thunar, xfce4-terminal, xfwm4),
 *      matching by WM_CLASS;
 *   2. maps a native Xfce "show desktop" style test window painting the zone's
 *      two colours so the zone framebuffer (/dev/fb0) has deterministic pixels;
 *   3. reads /dev/fb0 back and verifies the colours are present;
 *   4. prints one compact XFCE_CHECK line with counts and a final XFCE_DESKTOP_OK
 *      only if the Xfce components are really mapped and the framebuffer is OK.
 *
 * Output markers:
 *   XFCE_WIN name=<cls> mapped=<0|1> w=<w> h=<h>
 *   XFCE_FB bg=<0|1> fg=<0|1>
 *   XFCE_DESKTOP_OK / XFCE_DESKTOP_FAIL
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

struct found {
  char cls[64];
  int mapped;
  int w, h;
};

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
          /* de-dup by class keeping the largest window */
          int found = -1;
          for (int k = 0; k < nwins; k++) if (strcmp(wins[k].cls, cls) == 0) { found = k; break; }
          if (found < 0) {
            snprintf(wins[nwins].cls, sizeof wins[nwins].cls, "%s", cls);
            wins[nwins].mapped = 1; wins[nwins].w = wa.width; wins[nwins].h = wa.height;
            nwins++;
          } else if (wa.width * wa.height > wins[found].w * wins[found].h) {
            wins[found].w = wa.width; wins[found].h = wa.height;
          }
        }
      }
      /* recurse into WM frame windows */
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
  if (zid && zid[0] == 'c') { bg = 0xff00ffUL; fg = 0x00ffffUL; }
  const char *eb = getenv("X11_BG"), *ef = getenv("X11_FG");
  if (eb && strlen(eb) >= 6) bg = strtoul(eb, NULL, 16);
  if (ef && strlen(ef) >= 6) fg = strtoul(ef, NULL, 16);

  Display *d = NULL;
  for (int i = 0; i < 100 && !d; i++) { d = XOpenDisplay(NULL); if (!d) usleep(100000); }
  if (!d) { printf("XFCE_DESKTOP_FAIL XOPEN\n"); return 1; }
  XSetErrorHandler(ignore_x_error);
  printf("XFCE_XOPEN ok\n");
  int scr = DefaultScreen(d);
  Window root = RootWindow(d, scr);
  int SW = DisplayWidth(d, scr), SH = DisplayHeight(d, scr);

  /* Give the Xfce stack time to map its windows. */
  int have_panel = 0, have_thunar = 0, have_term = 0, have_desktop = 0, have_xfwm = 0;
  /* Cold-starting four GTK apps through the Ring-3 Linux ABI takes tens of
   * seconds each (lazy loading of all shared libraries); wait up to 14 min
   * wall-clock; each X tree walk is expensive under the ABI emulation. */
  /* Wait until xfce_launch (running as the WM) has spawned the whole stack. */
  for (int w = 0; w < 1200; w++) {
    if (access("/tmp/xfce_ready", F_OK) == 0) break;
    usleep(100000);
  }
  struct timespec t_start; clock_gettime(CLOCK_MONOTONIC, &t_start);
  int iter = 0;
  for (;;) {
    nwins = 0;
    walk(d, root, root, 0);
    have_panel = have_thunar = have_term = have_desktop = have_xfwm = 0;
    for (int k = 0; k < nwins; k++) {
      if (strcasecmp(wins[k].cls, "xfce4-panel") == 0) have_panel = 1;
      else if (strcmp(wins[k].cls, "Thunar") == 0) have_thunar = 1;
      else if (strcmp(wins[k].cls, "Xfce4-terminal") == 0) have_term = 1;
      else if (strcmp(wins[k].cls, "Xfdesktop") == 0) have_desktop = 1;
      else if (strcmp(wins[k].cls, "Xfwm4") == 0) have_xfwm = 1;
    }
    if (have_panel && have_thunar && have_term && have_desktop && have_xfwm) break;
    if (iter % 10 == 0) {
      printf("XFCE_WAIT iter=%d t=%lds panel=%d desktop=%d thunar=%d terminal=%d xfwm4=%d\n",
             iter, elapsed_secs(t_start), have_panel, have_desktop, have_thunar, have_term, have_xfwm);
      /* one-line dump of all classed windows (mapped or not) so the progress
       * of each component is visible in the serial log */
      printf("XFCE_WINS");
      for (int k = 0; k < nwins; k++) printf(" %s:%dx%d", wins[k].cls, wins[k].w, wins[k].h);
      printf("\n");
      if (iter == 10 || iter == 100) {
        const char *lfs[] = { "/tmp/desktop.out", "/tmp/thunar.out", "/tmp/terminal.out", NULL };
        for (int li = 0; lfs[li]; li++) {
          int lf = open(lfs[li], O_RDONLY);
          if (lf < 0) continue;
          char b[512]; ssize_t n = read(lf, b, sizeof b - 1); close(lf);
          if (n > 0) { b[n] = 0; printf("XFCE_LOG %s: %.300s\n", lfs[li], b); }
        }
      }
    }
    long limit_s = 840;
    if (getenv("XFCE_CHECK_TIMEOUT")) limit_s = atol(getenv("XFCE_CHECK_TIMEOUT"));
    if (elapsed_secs(t_start) > limit_s) break;
    iter++;
    usleep(300000);
  }
  for (int k = 0; k < nwins; k++)
    printf("XFCE_WIN name=%s mapped=%d w=%d h=%d\n", wins[k].cls, wins[k].mapped, wins[k].w, wins[k].h);
  /* Dump every window in the tree (including non-viewable, recursively) for
   * diagnosis: shows whether the components created windows at all. */
  {
    Window todo[512]; int nth = 0, nd = 0;
    todo[nth++] = root;
    while (nd < nth && nd < 500) {
      Window w0 = todo[nd++];
      Window rr, par, *kids = NULL; unsigned int nk = 0;
      if (!XQueryTree(d, w0, &rr, &par, &kids, &nk)) continue;
      for (unsigned int k = 0; k < nk && nth < 512; k++) {
        XWindowAttributes wa; char cls[64] = ""; char nm[128] = "";
        XGetWindowAttributes(d, kids[k], &wa);
        XClassHint ch;
        if (XGetClassHint(d, kids[k], &ch)) {
          if (ch.res_class) { snprintf(cls, sizeof cls, "%s", ch.res_class); XFree(ch.res_class); }
          if (ch.res_name) XFree(ch.res_name);
        }
        printf("XFCE_ALLWIN w=0x%lx cls=%s map=%d w=%d h=%d\n", (unsigned long)kids[k], cls, wa.map_state, wa.width, wa.height);
        todo[nth++] = kids[k];
      }
      if (kids) XFree(kids);
    }
    fflush(stdout);
  }
  printf("XFCE_COMPONENTS panel=%d desktop=%d thunar=%d terminal=%d xfwm4=%d\n",
         have_panel, have_desktop, have_thunar, have_term, have_xfwm);

  /* Paint an ordinary X11 test window in the zone's colours, managed by xfwm4,
   * so the zone framebuffer has deterministic pixels confirmed via /dev/fb0. */
  Window w = XCreateSimpleWindow(d, root, 10, 10, SW / 2, SH / 2, 0, 0, bg);
  XSelectInput(d, w, ExposureMask | StructureNotifyMask);
  XSizeHints *sh = XAllocSizeHints();
  if (sh) { sh->flags = USPosition | PPosition | USSize | PSize; sh->x = 10; sh->y = 10; sh->width = SW / 2; sh->height = SH / 2; XSetWMNormalHints(d, w, sh); XFree(sh); }
  XStoreName(d, w, "xfce-check");
  XMapWindow(d, w);
  GC gc = XCreateGC(d, w, 0, NULL);
  XEvent ev;
  int fb_bg = 0, fb_fg = 0;
  static unsigned char fbuf[65536];
  int dbg_rounds = 0;
  /* xfwm4 may still be initialising and can take a while to manage our test
   * window; repaint and sample /dev/fb0 in 64 KiB chunks (the ABI server caps
   * each read at 64 KiB) until both colours are present. */
  for (int round = 0; round < 60 && !(fb_bg && fb_fg); round++) {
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
          /* /dev/fb0 is XRGB8888 little-endian: bytes [B,G,R,X]. */
          unsigned int v = (fbuf[i+2] << 16) | (fbuf[i+1] << 8) | fbuf[i];
          if (v == (bg & 0xffffff)) fb_bg = 1;
          if (v == (fg & 0xffffff)) fb_fg = 1;
        }
      }
      close(fb);
    }
    dbg_rounds = round + 1;
  }
  {
    char t[128]; int n = snprintf(t, sizeof t, "XFCE_FB bg=%d fg=%d rounds=%d\n", fb_bg, fb_fg, dbg_rounds);
    if (n > 0) write(1, t, n);
    int rf = open("/tmp/xfce_result.txt", O_WRONLY | O_CREAT | O_TRUNC, 0666);
    if (rf >= 0) { if (n > 0) { if (write(rf, t, n) < 0) {} } close(rf); }
  }
  int ok = have_panel && have_desktop && have_thunar && have_term && have_xfwm && fb_bg && fb_fg;
  if (ok) write(1, "XFCE_DESKTOP_OK\n", 16); else write(1, "XFCE_DESKTOP_FAIL\n", 18);
  if (ok && getenv("X11_KEEP")) {
    /* Persistent desktop mode: keep the painted window mapped and the Xfce
     * stack alive so the zone framebuffer stays visible to the host scanout
     * switcher (the host stops the whole VM when it is done). */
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
