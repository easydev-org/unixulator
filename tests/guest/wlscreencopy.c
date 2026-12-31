/* wlscreencopy — minimal Wayland client for the sway/labwc E2E test.
 *
 * Connects to $WAYLAND_DISPLAY, creates a toplevel window (xdg-shell) filled
 * with a solid colour via a wl_shm buffer, waits until it is configured and
 * committed, then uses the wlr-screencopy protocol to copy the compositor's
 * output into a shm buffer and prints whether the expected colour is present.
 *
 * Output:
 *   WL_CONNECTED
 *   WL_SHM_OK WxH
 *   WL_BUFFER_COMMITTED
 *   WL_SCREENCOPY bg=<0|1> fg=<0|1> (fg=second colour; optional)
 *   WL_DONE
 *
 * Usage: wlscreencopy [bg_rrggbb] [rect_rrggbb]
 *   default: bg 00ff00, rect ff0000 (same zone colours as x11demo).
 */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <wayland-client.h>
#include "xdg-shell-client.h"
#include "wlr-screencopy-client.h"

static int memfd_create_wrap(const char *name, unsigned int flags) {
  return (int)syscall(SYS_memfd_create, name, flags);
}

#include <poll.h>
/* Dispatch pending events, waiting at most timeout_ms for more. */
static int dispatch_timeout(struct wl_display *d, int timeout_ms) {
  while (wl_display_prepare_read(d) != 0) {
    if (wl_display_dispatch_pending(d) < 0) return -1;
  }
  wl_display_flush(d);
  struct pollfd pfd = { .fd = wl_display_get_fd(d), .events = POLLIN };
  int r = poll(&pfd, 1, timeout_ms);
  if (r > 0) {
    if (wl_display_read_events(d) < 0) return -1;
  } else {
    wl_display_cancel_read(d);
  }
  if (wl_display_dispatch_pending(d) < 0) return -1;
  return r;
}

struct state {
  struct wl_display *display;
  struct wl_compositor *compositor;
  struct wl_shm *shm;
  struct xdg_wm_base *wm_base;
  struct zwlr_screencopy_manager_v1 *screencopy;
  struct wl_output *output;
  uint32_t out_w, out_h;
  int keep_fb_w, keep_fb_h;
  int keep_fb_fd;
  struct xdg_surface *xdg_surf;
  struct xdg_toplevel *toplevel;
  struct wl_surface *surface;
  struct wl_buffer *buffer;
  int configured, committed, frame_done;
  uint32_t bg, fg;
};

static void shm_format(void *data, struct wl_shm *shm, uint32_t fmt) {
  (void)data; (void)shm; (void)fmt;
}
static const struct wl_shm_listener shm_listener = { shm_format };

static void wm_base_ping(void *data, struct xdg_wm_base *b, uint32_t serial) {
  (void)data; xdg_wm_base_pong(b, serial);
}
static const struct xdg_wm_base_listener wm_base_listener = { wm_base_ping };

static void xdg_surface_configure(void *data, struct xdg_surface *s, uint32_t serial) {
  struct state *st = data;
  xdg_surface_ack_configure(s, serial);
  st->configured = 1;
}
static const struct xdg_surface_listener xdg_surface_listener = { xdg_surface_configure };

static void toplevel_configure(void *data, struct xdg_toplevel *t, int32_t w, int32_t h, struct wl_array *states) {
  (void)data; (void)t; (void)w; (void)h; (void)states;
}
static void toplevel_close(void *data, struct xdg_toplevel *t) { (void)data; (void)t; }
static void toplevel_bounds(void *data, struct xdg_toplevel *t, int32_t w, int32_t h) { (void)data; (void)t; (void)w; (void)h; }
static void toplevel_caps(void *data, struct xdg_toplevel *t, struct wl_array *caps) { (void)data; (void)t; (void)caps; }
static const struct xdg_toplevel_listener toplevel_listener = {
  toplevel_configure, toplevel_close, toplevel_bounds, toplevel_caps
};

static void buffer_release(void *data, struct wl_buffer *b) { (void)data; (void)b; }
static const struct wl_buffer_listener buffer_listener = { buffer_release };

static void out_geometry(void *data, struct wl_output *o, int32_t x, int32_t y, int32_t pw, int32_t ph, int32_t subpixel, const char *make, const char *model, int32_t transform) {
  (void)data; (void)o; (void)x; (void)y; (void)pw; (void)ph; (void)subpixel; (void)make; (void)model; (void)transform;
}
static void out_mode(void *data, struct wl_output *o, uint32_t flags, int32_t w, int32_t h, int32_t refresh) {
  (void)o; (void)refresh;
  struct state *st = data;
  if ((flags & 1) || (!st->out_w && w > 0)) { st->out_w = (uint32_t)w; st->out_h = (uint32_t)h; }
}
static void out_done(void *data, struct wl_output *o) { (void)data; (void)o; }
static void out_scale(void *data, struct wl_output *o, int32_t f) { (void)data; (void)o; (void)f; }
static void out_name(void *data, struct wl_output *o, const char *n) { (void)data; (void)o; (void)n; }
static void out_desc(void *data, struct wl_output *o, const char *d) { (void)data; (void)o; (void)d; }
static const struct wl_output_listener out_listener = { out_geometry, out_mode, out_done, out_scale, out_name, out_desc };

static void reg_global(void *data, struct wl_registry *reg, uint32_t name, const char *iface, uint32_t ver) {
  struct state *st = data;
  if (strcmp(iface, wl_compositor_interface.name) == 0) {
    st->compositor = wl_registry_bind(reg, name, &wl_compositor_interface, 4);
  } else if (strcmp(iface, wl_shm_interface.name) == 0) {
    st->shm = wl_registry_bind(reg, name, &wl_shm_interface, 1);
    wl_shm_add_listener(st->shm, &shm_listener, st);
  } else if (strcmp(iface, xdg_wm_base_interface.name) == 0) {
    st->wm_base = wl_registry_bind(reg, name, &xdg_wm_base_interface, 2);
    xdg_wm_base_add_listener(st->wm_base, &wm_base_listener, st);
  } else if (strcmp(iface, zwlr_screencopy_manager_v1_interface.name) == 0) {
    st->screencopy = wl_registry_bind(reg, name, &zwlr_screencopy_manager_v1_interface, 3);
  } else if (strcmp(iface, wl_output_interface.name) == 0) {
    if (!st->output) {
      st->output = wl_registry_bind(reg, name, &wl_output_interface, 1);
      wl_output_add_listener(st->output, &out_listener, st);
    }
  }
}
static void reg_remove(void *data, struct wl_registry *reg, uint32_t name) { (void)data; (void)reg; (void)name; }
static const struct wl_registry_listener reg_listener = { reg_global, reg_remove };

static struct wl_buffer *make_shm_buffer(struct state *st, int w, int h, uint32_t color, void **map_out, size_t *size_out) {
  int stride = w * 4;
  size_t size = (size_t)stride * h;
  int fd = memfd_create_wrap("wl-shm", MFD_CLOEXEC);
  if (fd < 0) return NULL;
  if (ftruncate(fd, size) < 0) { close(fd); return NULL; }
  void *map = mmap(NULL, size, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
  if (map == MAP_FAILED) { close(fd); return NULL; }
  uint32_t *px = map;
  for (size_t i = 0; i < (size_t)w * h; i++) px[i] = color;
  struct wl_shm_pool *pool = wl_shm_create_pool(st->shm, fd, size);
  struct wl_buffer *buf = wl_shm_pool_create_buffer(pool, 0, w, h, stride, WL_SHM_FORMAT_XRGB8888);
  wl_shm_pool_destroy(pool);
  close(fd);
  if (map_out) *map_out = map;
  if (size_out) *size_out = size;
  return buf;
}

struct copy_state {
  struct state *st;
  uint32_t *pixels;
  int w, h;
  int done;
  int has_bg, has_fg;
  int keep_capture;
  struct wl_buffer *buf;
};
static void copy_buffer(void *data, struct zwlr_screencopy_frame_v1 *f, uint32_t fmt, uint32_t w, uint32_t h, uint32_t stride) {
  struct copy_state *cs = data;
  (void)f; (void)fmt;
  cs->w = (int)w; cs->h = (int)h;
  (void)stride;
}
static void copy_flags(void *data, struct zwlr_screencopy_frame_v1 *f, uint32_t flags) { (void)data; (void)f; (void)flags; }
static void copy_ready(void *data, struct zwlr_screencopy_frame_v1 *f, uint32_t tv_sec_hi, uint32_t tv_sec_lo, uint32_t tv_nsec) {
  (void)f; (void)tv_sec_hi; (void)tv_sec_lo; (void)tv_nsec;
}
static void copy_failed(void *data, struct zwlr_screencopy_frame_v1 *f) { (void)f; ((struct copy_state *)data)->done = 1; }
static void copy_damage(void *data, struct zwlr_screencopy_frame_v1 *f, uint32_t x, uint32_t y, uint32_t w, uint32_t h) { (void)data; (void)f; (void)x; (void)y; (void)w; (void)h; }
static void copy_linux_dmabuf(void *data, struct zwlr_screencopy_frame_v1 *f, uint32_t fmt, uint32_t w, uint32_t h) { (void)data; (void)f; (void)fmt; (void)w; (void)h; }
static void copy_buffer_done(void *data, struct zwlr_screencopy_frame_v1 *f) {
  struct copy_state *cs = data;
  struct state *st = cs->st;
  if (cs->pixels) { munmap(cs->pixels, (size_t)cs->w * cs->h * 4); cs->pixels = NULL; }
  void *map = NULL; size_t size = 0;
  struct wl_buffer *buf = make_shm_buffer(st, cs->w, cs->h, 0, &map, &size);
  if (!buf) { cs->done = 1; return; }
  cs->pixels = map;
  cs->buf = buf;
  zwlr_screencopy_frame_v1_copy(f, buf);
  if (!cs->keep_capture) wl_buffer_add_listener(buf, &buffer_listener, st);
}
static void copy_ready2(void *data, struct zwlr_screencopy_frame_v1 *f, uint32_t tv_sec_hi, uint32_t tv_sec_lo, uint32_t tv_nsec) {
  (void)f; (void)tv_sec_hi; (void)tv_sec_lo; (void)tv_nsec;
  struct copy_state *cs = data;
  if (!cs->keep_capture) {
    uint32_t want_bg = cs->st->bg, want_fg = cs->st->fg;
    for (int i = 0; i < cs->w * cs->h; i++) {
      uint32_t v = cs->pixels[i] & 0xffffff;
      if (v == want_bg) cs->has_bg = 1;
      if (v == want_fg) cs->has_fg = 1;
    }
  }
  cs->done = 1;
}
static const struct zwlr_screencopy_frame_v1_listener copy_listener = {
  copy_buffer, copy_flags, copy_ready2, copy_failed, copy_damage, copy_linux_dmabuf, copy_buffer_done
};

int main(int argc, char **argv) {
  setvbuf(stdout, NULL, _IONBF, 0);
  struct state st;
  memset(&st, 0, sizeof st);
  st.bg = argc > 1 ? (uint32_t)strtoul(argv[1], NULL, 16) : 0x00ff00u;
  st.fg = argc > 2 ? (uint32_t)strtoul(argv[2], NULL, 16) : 0xff0000u;
  const char *kbg = getenv("WL_BG"), *kfg = getenv("WL_FG");
  if (kbg && strlen(kbg) >= 6) st.bg = (uint32_t)strtoul(kbg, NULL, 16);
  if (kfg && strlen(kfg) >= 6) st.fg = (uint32_t)strtoul(kfg, NULL, 16);
  int keep_mode = getenv("WAYLAND_KEEP") != NULL;
  st.keep_fb_fd = -1;
  if (keep_mode) {
    const char *fbw = getenv("FB0_W"), *fbh = getenv("FB0_H");
    st.keep_fb_w = fbw ? atoi(fbw) : 1024;
    st.keep_fb_h = fbh ? atoi(fbh) : 768;
    st.keep_fb_fd = open("/dev/fb0", O_RDWR);
  }
  st.display = wl_display_connect(NULL);
  if (!st.display) { printf("WL_CONNECT_FAIL\n"); return 1; }
  printf("WL_CONNECTED\n");
  struct wl_registry *reg = wl_display_get_registry(st.display);
  wl_registry_add_listener(reg, &reg_listener, &st);
  int r1 = wl_display_roundtrip(st.display);
  int r2 = wl_display_roundtrip(st.display);
  if (!st.compositor || !st.shm || !st.wm_base) { printf("WL_MISSING_GLOBALS\n"); return 1; }
  int W = 64, H = 48;
  if (keep_mode) { W = st.out_w ? (int)st.out_w : st.keep_fb_w; H = st.out_h ? (int)st.out_h : st.keep_fb_h; }
  printf("WL_OUTPUT %ux%u\n", st.out_w, st.out_h);
  st.surface = wl_compositor_create_surface(st.compositor);
  st.xdg_surf = xdg_wm_base_get_xdg_surface(st.wm_base, st.surface);
  xdg_surface_add_listener(st.xdg_surf, &xdg_surface_listener, &st);
  st.toplevel = xdg_surface_get_toplevel(st.xdg_surf);
  xdg_toplevel_add_listener(st.toplevel, &toplevel_listener, &st);
  xdg_toplevel_set_title(st.toplevel, "wldemo");
  if (keep_mode) xdg_toplevel_set_fullscreen(st.toplevel, st.output);
  wl_surface_commit(st.surface);
  for (int i = 0; i < 200 && !st.configured; i++) {
    dispatch_timeout(st.display, 50);
  }
  if (!st.configured) { printf("WL_NOT_CONFIGURED\n"); return 1; }
  void *map = NULL; size_t size = 0;
  st.buffer = make_shm_buffer(&st, W, H, st.bg, &map, &size);
  if (!st.buffer) { printf("WL_BUFFER_FAIL\n"); return 1; }
  /* Paint the rectangle in the middle. */
  uint32_t *px = map;
  for (int y = H / 4; y < H * 3 / 4; y++)
    for (int x = W / 4; x < W * 3 / 4; x++)
      px[y * W + x] = st.fg;
  wl_surface_attach(st.surface, st.buffer, 0, 0);
  wl_surface_damage_buffer(st.surface, 0, 0, W, H);
  wl_surface_commit(st.surface);
  for (int i = 0; i < 20; i++) { dispatch_timeout(st.display, 50); }
  printf("WL_BUFFER_COMMITTED\n");
  if ((!st.screencopy || !st.output) && keep_mode) {
    /* Compositor has no wlr-screencopy (KWin/Plasma): spawn the D-Bus
     * ScreenShot2 capture helper (blits to /dev/fb0) and keep our painted
     * window alive as the visible desktop content. */
    printf("WL_KEEP_READY out=%dx%d fb=%dx%d bg=%06x fg=%06x\n", W, H, st.keep_fb_w, st.keep_fb_h, st.bg & 0xffffff, st.fg & 0xffffff);
    const char *cap = access("/tmp/gnome_capture", X_OK) == 0 ? "/tmp/gnome_capture" : "/tmp/kwin_capture";
    pid_t kp = fork();
    if (kp == 0) { execl(cap, cap, (char *)NULL); _exit(127); }
    for (;;) { dispatch_timeout(st.display, 200); }
  }
  if (!st.screencopy || !st.output) { printf("WL_NO_SCREENCOPY\n"); return 1; }
  if (keep_mode) {
    /* Persistent Wayland desktop zone: continuously capture the compositor's
     * output with wlr-screencopy and blit it into the zone's /dev/fb0 (the
     * SharedPages that back the host scanout). */
    printf("WL_KEEP_READY out=%dx%d fb=%dx%d bg=%06x fg=%06x\n", W, H, st.keep_fb_w, st.keep_fb_h, st.bg & 0xffffff, st.fg & 0xffffff);
    fflush(stdout);
    int fbw = st.keep_fb_w, fbh = st.keep_fb_h;
    unsigned char *row = malloc((size_t)fbw * 4);
    if (!row) return 1;
    for (;;) {
      struct copy_state cs;
      memset(&cs, 0, sizeof cs);
      cs.st = &st;
      cs.keep_capture = 1;
      struct zwlr_screencopy_frame_v1 *frame = zwlr_screencopy_manager_v1_capture_output(st.screencopy, 0, st.output);
      zwlr_screencopy_frame_v1_add_listener(frame, &copy_listener, &cs);
      for (int i = 0; i < 200 && !cs.done; i++) dispatch_timeout(st.display, 50);
      if (cs.done && cs.pixels && st.keep_fb_fd >= 0) {
        for (int y = 0; y < fbh; y++) {
          if (y < cs.h) {
            uint32_t *src = cs.pixels + (size_t)y * (size_t)cs.w;
            for (int x = 0; x < fbw; x++) {
              uint32_t px = (x < cs.w) ? (src[x] | 0xff000000u) : 0;
              row[x*4+0] = (px >> 0) & 0xff;
              row[x*4+1] = (px >> 8) & 0xff;
              row[x*4+2] = (px >> 16) & 0xff;
              row[x*4+3] = 0xff;
            }
          } else memset(row, 0, (size_t)fbw * 4);
          size_t off = (size_t)y * (size_t)fbw * 4;
          size_t left = (size_t)fbw * 4;
          while (left > 0) {
            ssize_t n = pwrite(st.keep_fb_fd, row + ((size_t)fbw * 4 - left), left, (off_t)off);
            if (n <= 0) break;
            off += (size_t)n; left -= (size_t)n;
          }
        }
      }
      if (cs.pixels) munmap(cs.pixels, (size_t)cs.w * cs.h * 4);
      if (cs.buf) { wl_buffer_destroy(cs.buf); cs.buf = NULL; }
      zwlr_screencopy_frame_v1_destroy(frame);
      for (int i = 0; i < 4; i++) dispatch_timeout(st.display, 20);
    }
  }
  for (int i = 0; i < 20; i++) { dispatch_timeout(st.display, 50); }
  struct copy_state cs;
  memset(&cs, 0, sizeof cs);
  cs.st = &st;
  struct zwlr_screencopy_frame_v1 *frame = zwlr_screencopy_manager_v1_capture_output(st.screencopy, 0, st.output);
  zwlr_screencopy_frame_v1_add_listener(frame, &copy_listener, &cs);
  for (int i = 0; i < 300 && !cs.done; i++) {
    dispatch_timeout(st.display, 50);
  }
  printf("WL_SCREENCOPY bg=%d fg=%d done=%d\n", cs.has_bg, cs.has_fg, cs.done);
  zwlr_screencopy_frame_v1_destroy(frame);
  printf("WL_DONE\n");
  return (cs.done && cs.has_bg) ? 0 : 1;
}
