/* x11multi — multi-window X11 test client for a zone's Linux server.
 *
 * Creates two real top-level windows (w1 red, w2 blue), both reparented by
 * the window manager, and logs focus / geometry / close events to stdout so
 * an external evdev injector + launcher can verify real WM behaviour:
 *   - clicking a titlebar focuses that window (FocusIn)
 *   - dragging a titlebar moves the window (root-relative geometry changes)
 *   - Alt+Tab switches focus between the two windows
 *   - Alt+F10 maximizes the focused window (client size grows)
 *   - Alt+F4 / close button closes the focused window (WM_DELETE_WINDOW)
 *
 * Output lines:
 *   INIT w1=X,Y WxH w2=X,Y WxH
 *   FOCUS wN
 *   GEOM wN x=X y=Y w=W h=H
 *   CLOSED wN
 *   X11_MULTI_DONE
 */
#include <X11/Xlib.h>
#include <X11/Xutil.h>
#include <X11/Xatom.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <time.h>

static int ignore_x_error(Display *d, XErrorEvent *e) { (void)d; (void)e; return 0; }

static long now_ms(void) {
  struct timespec ts; clock_gettime(CLOCK_MONOTONIC, &ts);
  return (long)ts.tv_sec * 1000L + ts.tv_nsec / 1000000L;
}

static Display *d;
static Window w1, w2;
static GC gc;
static Atom wm_delete;
static int alive1 = 1, alive2 = 1;
static int last_x[2] = {-9999, -9999}, last_y[2] = {-9999, -9999};
static int last_w[2] = {-1, -1}, last_h[2] = {-1, -1};
static int last_focus = -1;

static void geom(int idx) {
  Window w = idx == 0 ? w1 : w2;
  if (!(idx == 0 ? alive1 : alive2)) return;
  Window rr, ch; int x = 0, y = 0;
  if (!XTranslateCoordinates(d, w, DefaultRootWindow(d), 0, 0, &x, &y, &ch)) return;
  Window root; int gx, gy; unsigned int gw = 0, gh = 0, gb, gd;
  if (!XGetGeometry(d, w, &root, &gx, &gy, &gw, &gh, &gb, &gd)) return;
  if (x != last_x[idx] || y != last_y[idx] || (int)gw != last_w[idx] || (int)gh != last_h[idx]) {
    last_x[idx] = x; last_y[idx] = y; last_w[idx] = (int)gw; last_h[idx] = (int)gh;
    printf("GEOM w%d x=%d y=%d w=%u h=%u\n", idx + 1, x, y, gw, gh);
    fflush(stdout);
  }
  /* Also report the WM frame (parent) geometry so the injector knows where the
   * titlebar is: frame top = client_y - titlebar_height. */
  {
    Window rr, par, *kids = NULL; unsigned int nk = 0;
    if (XQueryTree(d, w, &rr, &par, &kids, &nk)) {
      if (kids) XFree(kids);
      if (par != DefaultRootWindow(d)) {
        int fx = 0, fy = 0; Window ch;
        XTranslateCoordinates(d, par, DefaultRootWindow(d), 0, 0, &fx, &fy, &ch);
        Window pr; int px, py; unsigned int pw = 0, ph = 0, pb, pd;
        if (XGetGeometry(d, par, &pr, &px, &py, &pw, &ph, &pb, &pd)) {
          static int last_fx[2] = {-9999, -9999}, last_fy[2] = {-9999, -9999};
          static int last_fw[2] = {-1, -1}, last_fh[2] = {-1, -1};
          if (fx != last_fx[idx] || fy != last_fy[idx] || (int)pw != last_fw[idx] || (int)ph != last_fh[idx]) {
            last_fx[idx] = fx; last_fy[idx] = fy; last_fw[idx] = (int)pw; last_fh[idx] = (int)ph;
            printf("FRAME w%d x=%d y=%d w=%u h=%u\n", idx + 1, fx, fy, pw, ph);
            fflush(stdout);
          }
        }
      }
    }
  }
}

static void report_focus(void) {
  Window f = 0; int rev = 0;
  XGetInputFocus(d, &f, &rev);
  int idx = -1;
  if (f == w1 && alive1) idx = 0;
  else if (f == w2 && alive2) idx = 1;
  if (idx != last_focus && idx >= 0) {
    last_focus = idx;
    printf("FOCUS w%d t=%ld\n", idx + 1, now_ms());
    fflush(stdout);
  }
}

int main(int argc, char **argv) {
  (void)argc; (void)argv;
  setvbuf(stdout, NULL, _IONBF, 0);
  XSetErrorHandler(ignore_x_error);
  d = NULL;
  for (int i = 0; i < 100 && !d; i++) {
    d = XOpenDisplay(NULL);
    if (!d) usleep(100000);
  }
  if (!d) { printf("XOPEN_FAIL\n"); return 1; }
  int scr = DefaultScreen(d);
  Window root = RootWindow(d, scr);
  int SW = DisplayWidth(d, scr), SH = DisplayHeight(d, scr);
  printf("XOPEN_OK %dx%d\n", SW, SH);
  wm_delete = XInternAtom(d, "WM_DELETE_WINDOW", False);
  gc = XCreateGC(d, root, 0, NULL);

  int W = SW * 3 / 5, H = SH * 3 / 5;
  if (W < 40) W = 40;
  if (H < 30) H = 30;
  w1 = XCreateSimpleWindow(d, root, 2, 2, W, H, 0, 0, 0xff0000UL);
  w2 = XCreateSimpleWindow(d, root, SW / 2, SH / 2, W, H, 0, 0, 0x0000ffUL);
  Window ws[2] = { w1, w2 };
  const char *names[2] = { "win1", "win2" };
  for (int i = 0; i < 2; i++) {
    XStoreName(d, ws[i], names[i]);
    XSetWMProtocols(d, ws[i], &wm_delete, 1);
    XSelectInput(d, ws[i], ExposureMask | FocusChangeMask | StructureNotifyMask);
    XSizeHints *sh = XAllocSizeHints();
    if (sh) {
      sh->flags = USPosition | PPosition | USSize | PSize;
      sh->x = i == 0 ? 2 : SW / 2;
      sh->y = i == 0 ? 2 : SH / 2;
      sh->width = W; sh->height = H;
      XSetWMNormalHints(d, ws[i], sh);
      XFree(sh);
    }
    XMapWindow(d, ws[i]);
  }
  XSync(d, False);
  /* Wait until the WM has reparented both windows. */
  int managed = 0;
  for (int i = 0; i < 600 && managed < 2; i++) {
    managed = 0;
    for (int k = 0; k < 2; k++) {
      Window rr, par, *kids = NULL; unsigned int nk = 0;
      XQueryTree(d, ws[k], &rr, &par, &kids, &nk);
      if (kids) XFree(kids);
      if (par != root) managed++;
    }
    if (managed < 2) usleep(100000);
  }
  /* Wait for geometry to settle. */
  usleep(300000);
  for (int k = 0; k < 2; k++) {
    geom(k);
  }
  printf("INIT w1=%d,%d %dx%d w2=%d,%d %dx%d\n",
         last_x[0], last_y[0], last_w[0], last_h[0],
         last_x[1], last_y[1], last_w[1], last_h[1]);
  fflush(stdout);

  int panel_mode = getenv("X11_PANEL") != NULL;
  long start = now_ms();
  int closed = 0;
  while (closed < 2 && now_ms() - start < (panel_mode ? 4000 : 60000)) {
    while (XPending(d)) {
      XEvent ev; XNextEvent(d, &ev);
      int idx = (ev.xany.window == w1) ? 0 : (ev.xany.window == w2) ? 1 : -1;
      if (ev.type == ClientMessage && ev.xclient.message_type == wm_delete) {
        if (idx == 0 && alive1) {
          alive1 = 0; XDestroyWindow(d, w1); closed++;
          printf("CLOSED w1 t=%ld\n", now_ms()); fflush(stdout);
        } else if (idx == 1 && alive2) {
          alive2 = 0; XDestroyWindow(d, w2); closed++;
          printf("CLOSED w2 t=%ld\n", now_ms()); fflush(stdout);
        }
      } else if (ev.type == FocusIn && idx >= 0) {
        report_focus();
      } else if (ev.type == ConfigureNotify && idx >= 0) {
        geom(idx);
      } else if (ev.type == Expose && idx >= 0) {
        unsigned long col = idx == 0 ? 0xff0000UL : 0x0000ffUL;
        XSetForeground(d, gc, col);
        XFillRectangle(d, ws[idx], gc, 0, 0, W + 200, H + 200);
        XFlush(d);
      }
    }
    report_focus();
    usleep(20000);
  }
  for (int k = 0; k < 2; k++) geom(k);
  printf("X11_MULTI_DONE closed=%d\n", closed);
  fflush(stdout);
  XCloseDisplay(d);
  return (panel_mode || closed == 2) ? 0 : 1;
}
