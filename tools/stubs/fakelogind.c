/* fakelogind — minimal org.freedesktop.login1 stub on the system bus for
 * compositors that take DRM control through logind (muffin/cinnamon-wayland).
 * Implements the handful of calls mutter/muffin make: TakeControl, ReleaseControl,
 * GetSession, GetSessionByPID, GetSeat, CreateSession, and property getters.
 */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <dbus/dbus.h>
#include <fcntl.h>

static const char *PATH_SESSION = "/org/freedesktop/login1/session/1";
static const char *PATH_SEAT = "/org/freedesktop/login1/seat/seat0";
static const char *PATH_MANAGER = "/org/freedesktop/login1";

static DBusMessage *reply_empty(DBusMessage *m) { return dbus_message_new_method_return(m); }

static DBusMessage *reply_bool(DBusMessage *m, int v) {
  DBusMessage *r = dbus_message_new_method_return(m);
  dbus_bool_t b = v ? 1 : 0;
  dbus_message_append_args(r, DBUS_TYPE_BOOLEAN, &b, DBUS_TYPE_INVALID);
  return r;
}
static void append_variant(DBusMessageIter *it, const char *sig, void *val) {
  DBusMessageIter var;
  dbus_message_iter_open_container(it, DBUS_TYPE_VARIANT, sig, &var);
  dbus_message_iter_append_basic(&var, sig[0] == 'b' ? DBUS_TYPE_BOOLEAN : (sig[0] == 'u' ? DBUS_TYPE_UINT32 : (sig[0] == 'o' ? DBUS_TYPE_OBJECT_PATH : DBUS_TYPE_STRING)), val);
  dbus_message_iter_close_container(it, &var);
}
static void add_iface_props(DBusMessage *r, const char *iface, int is_session) {
  DBusMessageIter it, arr, ent, var;
  dbus_message_iter_init_append(r, &it);
  dbus_message_iter_open_container(&it, DBUS_TYPE_ARRAY, "{sv}", &arr);
  if (is_session) {
    const char *id = "1";
    dbus_message_iter_open_container(&arr, DBUS_TYPE_DICT_ENTRY, NULL, &ent);
    { const char *_k = "Id"; dbus_message_iter_append_basic(&ent, DBUS_TYPE_STRING, &_k); }
    dbus_message_iter_open_container(&ent, DBUS_TYPE_VARIANT, "s", &var);
    dbus_message_iter_append_basic(&var, DBUS_TYPE_STRING, &id);
    dbus_message_iter_close_container(&ent, &var);
    dbus_message_iter_close_container(&arr, &ent);
    const char *type = "wayland";
    dbus_message_iter_open_container(&arr, DBUS_TYPE_DICT_ENTRY, NULL, &ent);
    { const char *_k = "Type"; dbus_message_iter_append_basic(&ent, DBUS_TYPE_STRING, &_k); }
    dbus_message_iter_open_container(&ent, DBUS_TYPE_VARIANT, "s", &var);
    dbus_message_iter_append_basic(&var, DBUS_TYPE_STRING, &type);
    dbus_message_iter_close_container(&ent, &var);
    dbus_message_iter_close_container(&arr, &ent);
    const char *state = "active";
    dbus_message_iter_open_container(&arr, DBUS_TYPE_DICT_ENTRY, NULL, &ent);
    { const char *_k = "State"; dbus_message_iter_append_basic(&ent, DBUS_TYPE_STRING, &_k); }
    dbus_message_iter_open_container(&ent, DBUS_TYPE_VARIANT, "s", &var);
    dbus_message_iter_append_basic(&var, DBUS_TYPE_STRING, &state);
    dbus_message_iter_close_container(&ent, &var);
    dbus_message_iter_close_container(&arr, &ent);
    dbus_bool_t active = 1;
    dbus_message_iter_open_container(&arr, DBUS_TYPE_DICT_ENTRY, NULL, &ent);
    { const char *_k = "Active"; dbus_message_iter_append_basic(&ent, DBUS_TYPE_STRING, &_k); }
    dbus_message_iter_open_container(&ent, DBUS_TYPE_VARIANT, "b", &var);
    dbus_message_iter_append_basic(&var, DBUS_TYPE_BOOLEAN, &active);
    dbus_message_iter_close_container(&ent, &var);
    dbus_message_iter_close_container(&arr, &ent);
    dbus_bool_t remote = 0;
    dbus_message_iter_open_container(&arr, DBUS_TYPE_DICT_ENTRY, NULL, &ent);
    { const char *_k = "Remote"; dbus_message_iter_append_basic(&ent, DBUS_TYPE_STRING, &_k); }
    dbus_message_iter_open_container(&ent, DBUS_TYPE_VARIANT, "b", &var);
    dbus_message_iter_append_basic(&var, DBUS_TYPE_BOOLEAN, &remote);
    dbus_message_iter_close_container(&ent, &var);
    dbus_message_iter_close_container(&arr, &ent);
    /* Seat: (so) = (seat id, seat object path) */
    dbus_message_iter_open_container(&arr, DBUS_TYPE_DICT_ENTRY, NULL, &ent);
    { const char *_k = "Seat"; dbus_message_iter_append_basic(&ent, DBUS_TYPE_STRING, &_k); }
    dbus_message_iter_open_container(&ent, DBUS_TYPE_VARIANT, "(so)", &var);
    const char *sid = "seat0"; const char *spath = "/org/freedesktop/login1/seat/seat0";
    {
      DBusMessageIter st;
      dbus_message_iter_open_container(&var, DBUS_TYPE_STRUCT, NULL, &st);
      dbus_message_iter_append_basic(&st, DBUS_TYPE_STRING, &sid);
      dbus_message_iter_append_basic(&st, DBUS_TYPE_OBJECT_PATH, &spath);
      dbus_message_iter_close_container(&var, &st);
    }
    dbus_message_iter_close_container(&ent, &var);
    dbus_message_iter_close_container(&arr, &ent);
  } else {
    const char *type = "seat";
    dbus_message_iter_open_container(&arr, DBUS_TYPE_DICT_ENTRY, NULL, &ent);
    { const char *_k = "Type"; dbus_message_iter_append_basic(&ent, DBUS_TYPE_STRING, &_k); }
    dbus_message_iter_open_container(&ent, DBUS_TYPE_VARIANT, "s", &var);
    dbus_message_iter_append_basic(&var, DBUS_TYPE_STRING, &type);
    dbus_message_iter_close_container(&ent, &var);
    dbus_message_iter_close_container(&arr, &ent);
    const char *id = "seat0";
    dbus_message_iter_open_container(&arr, DBUS_TYPE_DICT_ENTRY, NULL, &ent);
    { const char *_k = "Id"; dbus_message_iter_append_basic(&ent, DBUS_TYPE_STRING, &_k); }
    dbus_message_iter_open_container(&ent, DBUS_TYPE_VARIANT, "s", &var);
    dbus_message_iter_append_basic(&var, DBUS_TYPE_STRING, &id);
    dbus_message_iter_close_container(&ent, &var);
    dbus_message_iter_close_container(&arr, &ent);
  }
  dbus_message_iter_close_container(&it, &arr);
}
static DBusMessage *reply_props(DBusMessage *m, int is_session) {
  DBusMessage *r = dbus_message_new_method_return(m);
  add_iface_props(r, NULL, is_session);
  return r;
}
int main(void) {
  DBusError err; dbus_error_init(&err);
  DBusConnection *c = dbus_bus_get(DBUS_BUS_SYSTEM, &err);
  if (!c) { fprintf(stderr, "fakelogind: no system bus: %s\n", err.message ? err.message : "?"); return 1; }
  dbus_bus_request_name(c, "org.freedesktop.login1", 0, &err);
  if (dbus_error_is_set(&err)) { fprintf(stderr, "fakelogind: name: %s\n", err.message); return 1; }
  fprintf(stderr, "fakelogind: up on %s\n", getenv("DBUS_SYSTEM_BUS_ADDRESS"));
  for (;;) {
    dbus_connection_read_write(c, 1000);
    DBusMessage *m;
    while ((m = dbus_connection_pop_message(c))) {
      if (dbus_message_get_type(m) == DBUS_MESSAGE_TYPE_METHOD_CALL) {
        fprintf(stderr, "fakelogind: call path=%s iface=%s member=%s\n",
                dbus_message_get_path(m) ? dbus_message_get_path(m) : "?",
                dbus_message_get_interface(m) ? dbus_message_get_interface(m) : "?",
                dbus_message_get_member(m) ? dbus_message_get_member(m) : "?");
      }
      if (dbus_message_is_method_call(m, "org.freedesktop.login1.Session", "TakeDevice")) {
        int fd = open("/dev/dri/card0", O_RDWR);
        if (fd < 0) fd = open("/dev/dri/card0", O_RDONLY);
        DBusMessage *r = dbus_message_new_method_return(m);
        dbus_bool_t paused = 0;
        dbus_message_append_args(r, DBUS_TYPE_UNIX_FD, &fd, DBUS_TYPE_BOOLEAN, &paused, DBUS_TYPE_INVALID);
        dbus_connection_send(c, r, NULL);
        dbus_connection_flush(c);
        dbus_message_unref(r);
        if (fd >= 0) close(fd);
        dbus_message_unref(m);
        continue;
      }
      if (dbus_message_is_method_call(m, "org.freedesktop.login1.Session", "TakeControl") ||
          dbus_message_is_method_call(m, "org.freedesktop.login1.Session", "ReleaseControl")) {
        DBusMessage *rr = reply_empty(m);
        dbus_bool_t ok = dbus_connection_send(c, rr, NULL);
        fprintf(stderr, "fakelogind: TakeControl send=%d\n", (int)ok);
        dbus_connection_flush(c);
        dbus_message_unref(rr);
      } else if (dbus_message_is_method_call(m, "org.freedesktop.login1.Manager", "GetSession")) {
        DBusMessage *r = dbus_message_new_method_return(m);
        const char *p = PATH_SESSION;
        dbus_message_append_args(r, DBUS_TYPE_OBJECT_PATH, &p, DBUS_TYPE_INVALID);
        dbus_connection_send(c, r, NULL); dbus_message_unref(r);
      } else if (dbus_message_is_method_call(m, "org.freedesktop.login1.Manager", "GetSeat")) {
        DBusMessage *r = dbus_message_new_method_return(m);
        const char *p = PATH_SEAT;
        dbus_message_append_args(r, DBUS_TYPE_OBJECT_PATH, &p, DBUS_TYPE_INVALID);
        dbus_connection_send(c, r, NULL); dbus_message_unref(r);
      } else if (dbus_message_is_method_call(m, "org.freedesktop.login1.Manager", "GetSessionByPID") ||
                 dbus_message_is_method_call(m, "org.freedesktop.login1.Manager", "GetSessionByClass")) {
        DBusMessage *r = dbus_message_new_method_return(m);
        const char *p = PATH_SESSION;
        dbus_message_append_args(r, DBUS_TYPE_OBJECT_PATH, &p, DBUS_TYPE_INVALID);
        dbus_connection_send(c, r, NULL); dbus_message_unref(r);
      } else if (dbus_message_is_method_call(m, "org.freedesktop.login1.Manager", "ListSessions")) {
        DBusMessage *r = dbus_message_new_method_return(m);
        DBusMessageIter it, arr;
        dbus_message_iter_init_append(r, &it);
        dbus_message_iter_open_container(&it, DBUS_TYPE_ARRAY, "(susso)", &arr);
        dbus_message_iter_close_container(&it, &arr);
        dbus_connection_send(c, r, NULL); dbus_message_unref(r);
      } else if (dbus_message_is_method_call(m, "org.freedesktop.login1.Manager", "GetUser")) {
        DBusMessage *r = dbus_message_new_method_return(m);
        const char *p = "/org/freedesktop/login1/user/0";
        dbus_message_append_args(r, DBUS_TYPE_OBJECT_PATH, &p, DBUS_TYPE_INVALID);
        dbus_connection_send(c, r, NULL); dbus_message_unref(r);
      } else if (dbus_message_is_method_call(m, "org.freedesktop.login1.Manager", "Inhibit")) {
        int fd = open("/dev/null", O_RDONLY);
        DBusMessage *r = dbus_message_new_method_return(m);
        DBusMessageIter it;
        dbus_message_iter_init_append(r, &it);
        dbus_message_iter_append_basic(&it, DBUS_TYPE_UNIX_FD, &fd);
        dbus_connection_send(c, r, NULL); dbus_connection_flush(c);
        dbus_message_unref(r);
        if (fd >= 0) close(fd);
        dbus_message_unref(m);
        continue;
      } else if (dbus_message_is_method_call(m, "org.freedesktop.login1.Manager", "GetSession") ||
                 dbus_message_is_method_call(m, "org.freedesktop.login1.Manager", "CanPowerOff") ||
                 dbus_message_is_method_call(m, "org.freedesktop.login1.Manager", "CanReboot") ||
                 dbus_message_is_method_call(m, "org.freedesktop.login1.Manager", "CanSuspend")) {
        DBusMessage *r = reply_bool(m, 1); dbus_connection_send(c, r, NULL); dbus_message_unref(r);
      } else if (dbus_message_is_method_call(m, "org.freedesktop.DBus.Properties", "Get")) {
        int sess = dbus_message_get_path(m) && strstr(dbus_message_get_path(m), "session");
        DBusMessage *r = reply_props(m, sess); dbus_connection_send(c, r, NULL); dbus_message_unref(r);
      } else if (dbus_message_is_method_call(m, "org.freedesktop.DBus.Properties", "GetAll")) {
        int sess = dbus_message_get_path(m) && strstr(dbus_message_get_path(m), "session");
        DBusMessage *r = reply_props(m, sess); dbus_connection_send(c, r, NULL); dbus_message_unref(r);
      } else if (dbus_message_get_type(m) == DBUS_MESSAGE_TYPE_METHOD_CALL) {
        dbus_connection_send(c, reply_empty(m), NULL);
      }
      dbus_message_unref(m);
    }
    dbus_connection_flush(c);
  }
}
