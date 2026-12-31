/* kwin_capture — minimal Wayland desktop pixel capture for KWin-based sessions
 * (Plasma, Plasma Bigscreen, Plasma Mobile).
 *
 * KWin does not implement wlr-screencopy; it exposes
 * org.kde.KWin.ScreenShot2 on the session bus instead. This helper calls
 * CaptureActiveScreen with a pipe fd, reads the raw image, and blits it into
 * the zone framebuffer (/dev/fb0) in keep mode. It never exits while the
 * compositor is alive.
 *
 * Output:
 *   KW_CAPTURE_READY WxH stride=... fmt=...
 *   KW_CAPTURE_FRAME <n>
 */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <errno.h>
#include <poll.h>
#include <time.h>
#include <dbus/dbus.h>

static long now_ms(void) {
  struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t);
  return t.tv_sec * 1000L + t.tv_nsec / 1000000L;
}

/* Parse the a{sv} results dict for integer/double entries we care about. */
static int parse_results(DBusMessage *reply, int *w, int *h, int *stride) {
  DBusMessageIter it, arr, ent, var;
  if (!dbus_message_iter_init(reply, &it)) return 0;
  if (dbus_message_iter_get_arg_type(&it) != DBUS_TYPE_ARRAY) return 0;
  dbus_message_iter_recurse(&it, &arr);
  while (dbus_message_iter_get_arg_type(&arr) == DBUS_TYPE_DICT_ENTRY) {
    dbus_message_iter_recurse(&arr, &ent);
    const char *key = NULL;
    if (dbus_message_iter_get_arg_type(&ent) == DBUS_TYPE_STRING) {
      dbus_message_iter_get_basic(&ent, &key);
      dbus_message_iter_next(&ent);
      if (dbus_message_iter_get_arg_type(&ent) == DBUS_TYPE_VARIANT) {
        dbus_message_iter_recurse(&ent, &var);
        int ty = dbus_message_iter_get_arg_type(&var);
        if (key && strcmp(key, "width") == 0 && ty == DBUS_TYPE_UINT32) {
          dbus_uint32_t v; dbus_message_iter_get_basic(&var, &v); *w = (int)v;
        } else if (key && strcmp(key, "height") == 0 && ty == DBUS_TYPE_UINT32) {
          dbus_uint32_t v; dbus_message_iter_get_basic(&var, &v); *h = (int)v;
        } else if (key && strcmp(key, "stride") == 0 && ty == DBUS_TYPE_UINT32) {
          dbus_uint32_t v; dbus_message_iter_get_basic(&var, &v); *stride = (int)v;
        }
      }
    }
    dbus_message_iter_next(&arr);
  }
  return 1;
}

static void blit_fb(int fbfd, const unsigned char *px, int w, int h, int stride) {
  int fbw = 1024, fbh = 768;
  const char *fw = getenv("FB0_W"), *fh = getenv("FB0_H");
  if (fw) fbw = atoi(fw);
  if (fh) fbh = atoi(fh);
  unsigned char *row = malloc((size_t)fbw * 4);
  if (!row) return;
  for (int y = 0; y < fbh; y++) {
    if (y < h) {
      const unsigned char *src = px + (size_t)y * (size_t)stride;
      for (int x = 0; x < fbw; x++) {
        if (x < w) {
          int o = x * 4;
          row[x*4+0] = src[o+0];
          row[x*4+1] = src[o+1];
          row[x*4+2] = src[o+2];
          row[x*4+3] = 0xff;
        } else {
          row[x*4+0] = row[x*4+1] = row[x*4+2] = 0; row[x*4+3] = 0xff;
        }
      }
    } else {
      memset(row, 0, (size_t)fbw * 4);
    }
    off_t off = (off_t)y * fbw * 4;
    size_t left = (size_t)fbw * 4;
    const unsigned char *p = row;
    while (left > 0) {
      ssize_t n = pwrite(fbfd, p, left, off);
      if (n <= 0) break;
      p += n; off += n; left -= (size_t)n;
    }
  }
  free(row);
}

int main(void) {
  setvbuf(stdout, NULL, _IONBF, 0);
  const char *ba = getenv("DBUS_SESSION_BUS_ADDRESS");
  if (!ba) { printf("KW_NO_SESSION_BUS\n"); return 1; }
  DBusError err; dbus_error_init(&err);
  DBusConnection *conn = dbus_bus_get(DBUS_BUS_SESSION, &err);
  if (!conn) { printf("KW_BUS_FAIL %s\n", err.message ? err.message : "?"); return 1; }
  int fbfd = open("/dev/fb0", O_RDWR);

  /* Wait until org.kde.KWin is on the bus. */
  for (int i = 0; i < 600; i++) {
    DBusMessage *m = dbus_message_new_method_call("org.freedesktop.DBus", "/org/freedesktop/DBus",
                                                  "org.freedesktop.DBus", "NameHasOwner");
    const char *name = "org.kde.KWin";
    dbus_message_append_args(m, DBUS_TYPE_STRING, &name, DBUS_TYPE_INVALID);
    DBusMessage *r = dbus_connection_send_with_reply_and_block(conn, m, 2000, &err);
    dbus_message_unref(m);
    dbus_bool_t has = 0;
    if (r) {
      dbus_message_get_args(r, &err, DBUS_TYPE_BOOLEAN, &has, DBUS_TYPE_INVALID);
      dbus_message_unref(r);
    } else {
      dbus_error_free(&err);
    }
    if (has) break;
    usleep(200000);
  }

  int frames = 0, ready = 0;
  for (;;) {
    int pfd[2];
    if (pipe(pfd) != 0) { perror("pipe"); return 1; }
    DBusMessage *m = dbus_message_new_method_call(
        "org.kde.KWin", "/org/kde/KWin/ScreenShot2", "org.kde.KWin.ScreenShot2",
        "CaptureActiveScreen");
    DBusMessageIter it, dict, ent;
    dbus_message_iter_init_append(m, &it);
    dbus_message_iter_open_container(&it, DBUS_TYPE_ARRAY, "{sv}", &dict);
    /* options: native-resolution */
    dbus_message_iter_open_container(&dict, DBUS_TYPE_DICT_ENTRY, NULL, &ent);
    const char *k = "native-resolution";
    dbus_message_iter_append_basic(&ent, DBUS_TYPE_STRING, &k);
    DBusMessageIter var;
    dbus_message_iter_open_container(&ent, DBUS_TYPE_VARIANT, "b", &var);
    dbus_bool_t tr = 1;
    dbus_message_iter_append_basic(&var, DBUS_TYPE_BOOLEAN, &tr);
    dbus_message_iter_close_container(&ent, &var);
    dbus_message_iter_close_container(&dict, &ent);
    dbus_message_iter_close_container(&it, &dict);
    dbus_message_append_args(m, DBUS_TYPE_UNIX_FD, &pfd[1], DBUS_TYPE_INVALID);
    close(pfd[1]);

    DBusMessage *r = dbus_connection_send_with_reply_and_block(conn, m, 5000, &err);
    dbus_message_unref(m);
    if (!r) {
      printf("KW_CAPTURE_ERR %s\n", err.message ? err.message : "?");
      dbus_error_free(&err);
      close(pfd[0]);
      usleep(200000);
      continue;
    }
    int w = 0, h = 0, stride = 0;
    parse_results(r, &w, &h, &stride);
    dbus_message_unref(r);
    if (w <= 0 || h <= 0) {
      printf("KW_CAPTURE_NOSIZE\n");
      close(pfd[0]);
      usleep(200000);
      continue;
    }
    if (stride < w * 4) stride = w * 4;
    size_t need = (size_t)stride * (size_t)h;
    unsigned char *buf = malloc(need);
    if (!buf) { close(pfd[0]); return 1; }
    size_t got = 0;
    long t0 = now_ms();
    while (got < need && now_ms() - t0 < 3000) {
      struct pollfd p = { .fd = pfd[0], .events = POLLIN };
      int pr = poll(&p, 1, 200);
      if (pr <= 0) continue;
      ssize_t n = read(pfd[0], buf + got, need - got);
      if (n <= 0) break;
      got += (size_t)n;
    }
    close(pfd[0]);
    if (!ready) {
      printf("KW_CAPTURE_READY %dx%d stride=%d fmt=bgra got=%zu\n", w, h, stride, got);
      printf("KEEP_READY\n");
      ready = 1;
    }
    if (fbfd >= 0 && got >= (size_t)h * (size_t)w * 4) {
      blit_fb(fbfd, buf, w, h, stride);
      if (frames == 0 || frames % 10 == 0) printf("KW_CAPTURE_FRAME %d\n", frames);
    }
    frames++;
    free(buf);
    usleep(200000);
  }
}
