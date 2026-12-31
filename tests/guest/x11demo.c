/* x11demo — X11 client run inside a zone's Linux server.
 *
 * Opens the zone's X display, paints a zone-specific background with a
 * rectangle, injects a key press and a mouse click through XTEST, checks that
 * the events reach the window, and reads the pixels back both via XGetImage
 * and via the guest's /dev/fb0 (the zone's SharedPages framebuffer).
 *
 * ZONE_ID=a (default): green background, red rectangle.
 * ZONE_ID=b:           blue background, white rectangle.
 */
#include <X11/Xlib.h>
#include <X11/Xutil.h>
#include <X11/keysym.h>
#include <X11/Xatom.h>
#include <X11/extensions/XTest.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <stdlib.h>
#include <fcntl.h>

static int ignore_x_error(Display *d, XErrorEvent *e) { (void)d; (void)e; return 0; }

int main(int argc, char **argv) {
  setvbuf(stdout, NULL, _IONBF, 0);
  XSetErrorHandler(ignore_x_error);
  const char *zid = getenv("ZONE_ID");
  int zone_b = zid && zid[0] == 'b';
  unsigned long bg = zone_b ? 0x0000ffUL : 0x00ff00UL;
  unsigned long fg = zone_b ? 0xffffffUL : 0xff0000UL;
  /* Per-zone palette for the multi-zone 1024x768 desktop test: a green/red,
   * b blue/white, c magenta/cyan, d cyan/yellow, e yellow/blue. */
  if (zid && zid[0]) {
    switch (zid[0]) {
      case 'a': bg = 0x00ff00UL; fg = 0xff0000UL; break;
      case 'b': bg = 0x0000ffUL; fg = 0xffffffUL; break;
      case 'c': bg = 0xff00ffUL; fg = 0x00ffffUL; break;
      case 'd': bg = 0x00ffffUL; fg = 0xffff00UL; break;
      case 'e': bg = 0xffff00UL; fg = 0x0000ffUL; break;
    }
  }
  {
    const char *eb = getenv("X11_BG"), *ef = getenv("X11_FG");
    if (eb && strlen(eb) >= 6) bg = strtoul(eb, NULL, 16);
    if (ef && strlen(ef) >= 6) fg = strtoul(ef, NULL, 16);
  }
  printf("ZONE=%s\n", zone_b ? "b" : "a");
  Display *d = NULL;
  for (int i = 0; i < 100 && !d; i++) {
    d = XOpenDisplay(NULL);
    if (!d) usleep(100000);
  }
  if (!d) { printf("XOPEN_FAIL DISPLAY=%s\n", getenv("DISPLAY") ? getenv("DISPLAY") : "(null)"); return 1; }
  int scr = DefaultScreen(d);
  Window root = RootWindow(d, scr);
  int SW = DisplayWidth(d, scr), SH = DisplayHeight(d, scr);
  printf("XOPEN_OK %dx%d\n", SW, SH);
  int wm_mode = getenv("X11_WM_MODE") != NULL;
  /* Keep the client full-screen: the injected pointer ends up at the
   * bottom-right corner of the 128x96 zone screen, so a smaller window would
   * lose focus/click events under focus-follows-mouse WMs like twm. */
  int W = SW, H = SH;
  Window w = XCreateSimpleWindow(d, root, 0, 0, W, H, 0, 0, bg);
  XSelectInput(d, w, ExposureMask | KeyPressMask | ButtonPressMask | PointerMotionMask | StructureNotifyMask);
  /* Ask the WM to honour our position (0,0) so the whole client stays on the
   * 128x96 zone screen (twm otherwise random-places it, possibly off-screen). */
  {
    XSizeHints *sh = XAllocSizeHints();
    if (sh) {
      sh->flags = USPosition | PPosition | USSize | PSize;
      sh->x = 0; sh->y = 0; sh->width = W; sh->height = H;
      XSetWMNormalHints(d, w, sh);
      XFree(sh);
    }
  }
  XMapWindow(d, w);
  XStoreName(d, w, "easyx11");
  XEvent ev;
  int mapped = 0;
  for (int i = 0; i < 100 && !mapped; i++) {
    while (XPending(d)) { XNextEvent(d, &ev); if (ev.type == MapNotify) mapped = 1; }
    if (!mapped) usleep(10000);
  }
  /* In WM mode wait until the window manager has reparented (managed) our
   * window, and note whether it also published the EWMH
   * _NET_SUPPORTING_WM_CHECK property. This can take a while under the ring-3
   * Linux ABI server (openbox loads dozens of shared libraries lazily). */
  int wm_managed = 0;
  int ox = 0, oy = 0;
  int keep_mode = getenv("X11_KEEP") != NULL;
  if (wm_mode) {
    /* Wait for the window manager to reparent (manage) our window; also
     * check the EWMH _NET_SUPPORTING_WM_CHECK property (openbox sets it, twm
     * does not). This can take a while under the ring-3 Linux ABI server
     * (openbox loads dozens of shared libraries lazily). */
    /* In persistent desktop mode (X11_KEEP) do not block the zone's
     * readiness on the WM's cold start: paint the zone screen right away and
     * let the WM manage the window whenever it is ready (it will trigger an
     * Expose which repaints). */
    int wait_iters = keep_mode ? 150 : 6000;
    for (int i = 0; i < wait_iters && !wm_managed; i++) {
      Window rr, par, *kids = NULL; unsigned int nk = 0;
      XQueryTree(d, w, &rr, &par, &kids, &nk);
      if (kids) XFree(kids);
      if (par != root) { wm_managed = 1; break; }
      usleep(100000);
    }
    int wm_ready = 0;
    {
      Atom prop = XInternAtom(d, "_NET_SUPPORTING_WM_CHECK", True);
      if (prop != None) {
        Atom actual = None; int fmt = 0; unsigned long nitems = 0, after = 0;
        unsigned char *data = NULL;
        if (XGetWindowProperty(d, root, prop, 0, 1, False, XA_WINDOW, &actual, &fmt,
                               &nitems, &after, &data) == Success
            && data != NULL && nitems >= 1) { wm_ready = 1; }
        if (data) XFree(data);
      }
    }
    printf("WM_READY=%d\n", wm_ready);
    Window child;
    for (int i = 0; i < 100; i++) {
      XTranslateCoordinates(d, w, root, 0, 0, &ox, &oy, &child);
      if (ox > 0 || oy > 0) break;
      usleep(50000);
    }
    printf("WM_MANAGED=%d ORIGIN=%d,%d\n", wm_managed, ox, oy);
    if (!wm_managed && !keep_mode) { printf("X11_DEMO_FAIL\n"); XCloseDisplay(d); return 1; }
    /* The WM reparents (and may briefly unmap) the client window; wait until
     * it is viewable again before painting / XGetImage. */
    for (int i = 0; i < 100; i++) {
      XWindowAttributes wa;
      if (XGetWindowAttributes(d, w, &wa) && wa.map_state == IsViewable) break;
      usleep(50000);
    }
  }
  /* Persistent desktop mode (X11_KEEP): paint the zone screen and stay mapped
   * forever so the host can switch scanouts and screenshot the live desktop. */
  /* In WM mode the WM may resize the client (e.g. openbox adds a title bar
   * and shrinks the client area), which clears the window with its background.
   * Wait for the geometry to stabilise before painting. */
  if (wm_mode) {
    Window rr, ch; int gx, gy; unsigned int gw = 0, gh = 0, gb, gd;
    unsigned int pw = 0, ph = 0;
    for (int i = 0; i < 60; i++) {
      XGetGeometry(d, w, &rr, &gx, &gy, &gw, &gh, &gb, &gd);
      if (gw == pw && gh == ph && gw > 0) break;
      pw = gw; ph = gh;
      usleep(100000);
    }
  }
  GC gc = XCreateGC(d, w, 0, NULL);
  #define DRAW_CONTENT() do { \
    XSetForeground(d, gc, bg); \
    XFillRectangle(d, w, gc, 0, 0, W, H); \
    XSetForeground(d, gc, fg); \
    XFillRectangle(d, w, gc, W/4, H/4, W/2, H/2); \
    XFlush(d); } while (0)
  DRAW_CONTENT();
  usleep(100000);
  if (keep_mode) {
    printf("X11_KEEP_READY wm=%d %dx%d bg=%06lx fg=%06lx\n", wm_managed, SW, SH, bg & 0xffffff, fg & 0xffffff);
    fflush(stdout);
    for (;;) {
      while (XPending(d)) {
        XNextEvent(d, &ev);
        if (ev.type == Expose) DRAW_CONTENT();
      }
      XFlush(d);
      usleep(100000);
    }
  }
  /* Inject key 'a' and mouse click via XTEST. */
  int ev_base, err_base, maj, min;
  int xtest = XTestQueryExtension(d, &ev_base, &err_base, &maj, &min);
  printf("XTEST=%d %d.%d\n", xtest, maj, min);
  KeyCode kc = XKeysymToKeycode(d, XK_a);
  KeyCode expect_kc = XKeysymToKeycode(d, zone_b ? XK_b : XK_a);
  printf("KEYCODE_A=%d EXPECT=%d\n", kc, expect_kc);
  int no_xtest = getenv("X11_NO_XTEST") != NULL;
  if (no_xtest) {
    /* External evdev injector drives /dev/input/event0/1; no synthetic events. */
    printf("XTEST_SKIPPED\n");
  } else {
    XTestFakeKeyEvent(d, kc, True, 0);
    XTestFakeKeyEvent(d, kc, False, 0);
    XTestFakeMotionEvent(d, -1, W/3, H/3, 0);
    XTestFakeButtonEvent(d, 1, True, 0);
    XTestFakeButtonEvent(d, 1, False, 0);
    XFlush(d);
  }
  int got_key = 0, got_btn = 0, got_motion = 0, wrong_key = 0;
  for (int i = 0; i < 1200; i++) {
    while (XPending(d)) {
      XNextEvent(d, &ev);
      if (ev.type == KeyPress) {
        printf("GOT_KEY keycode=%d\n", ev.xkey.keycode);
        if (no_xtest) { if (ev.xkey.keycode == expect_kc) got_key = 1; else wrong_key = 1; }
        else got_key = 1;
      }
      else if (ev.type == ButtonPress) { got_btn = 1; printf("GOT_BTN btn=%u x=%d y=%d\n", ev.xbutton.button, ev.xbutton.x, ev.xbutton.y); }
      else if (ev.type == MotionNotify) { got_motion = 1; }
      else if (ev.type == Expose) { DRAW_CONTENT(); }
    }
    if (got_key && got_btn) break;
    usleep(10000);
  }
  printf("EVENTS key=%d btn=%d motion=%d wrong_key=%d\n", got_key, got_btn, got_motion, wrong_key);
  /* Check the painted rectangle via a small XGetImage (a full-window image can
   * fail with BadMatch when the WM places the window partially off-screen). */
  XImage *img = NULL;
  for (int i = 0; i < 20 && !img; i++) {
    XSync(d, False);
    img = XGetImage(d, w, W/4+2, H/4+2, 1, 1, AllPlanes, ZPixmap);
    if (!img) usleep(50000);
  }
  int got_img = img != NULL;
  unsigned long px = img ? XGetPixel(img, 0, 0) : 0;
  if (img) XDestroyImage(img);
  printf("PIXEL=%06lx img=%d\n", px & 0xffffff, got_img);
  /* Read the zone framebuffer back through the guest's /dev/fb0 (the zone's
   * SharedPages, mapped zero-copy into the X server) and confirm both the
   * client background and the painted rect are present. */
  for (int i = 0; i < 10; i++) { XFlush(d); usleep(30000); }
  int has_bg = 0, has_fg = 0;
  {
    int fb = open("/dev/fb0", O_RDONLY);
    if (fb >= 0) {
      size_t total = (size_t)SW * SH * 4;
      unsigned char *buf = malloc(total);
      ssize_t r = buf ? pread(fb, buf, total, 0) : -1;
      if (r > 0) {
        for (ssize_t i = 0; i + 4 <= r; i += 4) {
          unsigned int v = buf[i] | (buf[i+1] << 8) | (buf[i+2] << 16);
          if (v == (bg & 0xffffff)) has_bg = 1;
          if (v == (fg & 0xffffff)) has_fg = 1;
        }
      }
      free(buf);
      close(fb);
      printf("FB0_PIXELS bg=%d fg=%d\n", has_bg, has_fg);
      if (has_bg && has_fg) printf("FB0_PIXELS_OK\n"); else printf("FB0_PIXELS_FAIL\n");
    } else {
      printf("FB0_OPEN_FAIL\n");
    }
  }
  for (int i=0;i<20;i++){ XFlush(d); usleep(50000); }
  int ok = 0;
  if (got_key && got_btn && has_bg && has_fg && (!got_img || (px & 0xffffff) == (fg & 0xffffff))) {
    printf("X11_DEMO_OK\n");
    fflush(stdout);
    /* Keep the window mapped briefly so the launcher can snapshot the zone
     * framebuffer before XCloseDisplay tears the window down and the WM
     * repaints the desktop over it. */
    usleep(1500000);
    ok = 1;
  } else {
    printf("X11_DEMO_FAIL\n");
  }
  XCloseDisplay(d);
  return ok ? 0 : 1;
}
