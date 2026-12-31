/* fakesession — minimal org.gnome.SessionManager stub.
 * Usage: fakesession [-S]   (-S = listen on the SYSTEM bus instead of session)
 * Logs every call to stderr so we can see what gnome-shell asks for. */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <dbus/dbus.h>
#include <time.h>
static long ms(void){ struct timespec ts; clock_gettime(CLOCK_MONOTONIC, &ts); return ts.tv_sec*1000L + ts.tv_nsec/1000000L; }
static int is_system = 0;

static void add_prop(DBusMessageIter *arr, const char *key, const char *val) {
  DBusMessageIter ent, var;
  dbus_message_iter_open_container(arr, DBUS_TYPE_DICT_ENTRY, NULL, &ent);
  dbus_message_iter_append_basic(&ent, DBUS_TYPE_STRING, &key);
  dbus_message_iter_open_container(&ent, DBUS_TYPE_VARIANT, "s", &var);
  dbus_message_iter_append_basic(&var, DBUS_TYPE_STRING, &val);
  dbus_message_iter_close_container(&ent, &var);
  dbus_message_iter_close_container(arr, &ent);
}
static void add_prop_b(DBusMessageIter *arr, const char *key, dbus_bool_t val) {
  DBusMessageIter ent, var;
  dbus_message_iter_open_container(arr, DBUS_TYPE_DICT_ENTRY, NULL, &ent);
  dbus_message_iter_append_basic(&ent, DBUS_TYPE_STRING, &key);
  dbus_message_iter_open_container(&ent, DBUS_TYPE_VARIANT, "b", &var);
  dbus_message_iter_append_basic(&var, DBUS_TYPE_BOOLEAN, &val);
  dbus_message_iter_close_container(&ent, &var);
  dbus_message_iter_close_container(arr, &ent);
}
static void add_prop_u(DBusMessageIter *arr, const char *key, dbus_uint32_t val) {
  DBusMessageIter ent, var;
  dbus_message_iter_open_container(arr, DBUS_TYPE_DICT_ENTRY, NULL, &ent);
  dbus_message_iter_append_basic(&ent, DBUS_TYPE_STRING, &key);
  dbus_message_iter_open_container(&ent, DBUS_TYPE_VARIANT, "u", &var);
  dbus_message_iter_append_basic(&var, DBUS_TYPE_UINT32, &val);
  dbus_message_iter_close_container(&ent, &var);
  dbus_message_iter_close_container(arr, &ent);
}

int main(int argc, char **argv) {
  for (int i = 1; i < argc; i++) if (strcmp(argv[i], "-S") == 0) is_system = 1;
  DBusError err; dbus_error_init(&err);
  DBusConnection *c = dbus_bus_get(is_system ? DBUS_BUS_SYSTEM : DBUS_BUS_SESSION, &err);
  if (!c) { fprintf(stderr, "fakesession: no bus: %s\n", err.message ? err.message : "?"); return 1; }
  int r = dbus_bus_request_name(c, "org.gnome.SessionManager", DBUS_NAME_FLAG_REPLACE_EXISTING, &err);
  fprintf(stderr, "fakesession: up (%s) req=%d\n", is_system ? "system" : "session", r);
  for (;;) {
    dbus_connection_read_write(c, 1000);
    DBusMessage *m;
    while ((m = dbus_connection_pop_message(c))) {
      const char *iface = dbus_message_get_interface(m);
      const char *mem = dbus_message_get_member(m);
      const char *path = dbus_message_get_path(m);
      if (dbus_message_get_type(m) == DBUS_MESSAGE_TYPE_METHOD_CALL && mem) {
        fprintf(stderr, "fakesession: call t=%ld path=%s iface=%s member=%s\n", ms(), path?path:"?", iface?iface:"?", mem);
        DBusMessage *rep = dbus_message_new_method_return(m);
        if (strcmp(mem, "RegisterClient") == 0) {
          static int g_client_id = 1;
          char buf[64]; snprintf(buf, sizeof buf, "/org/gnome/SessionManager/Client%d", ++g_client_id);
          const char *p = buf;
          dbus_message_append_args(rep, DBUS_TYPE_OBJECT_PATH, &p, DBUS_TYPE_INVALID);
        } else if (strcmp(mem, "IsSessionRunning") == 0 || strcmp(mem, "CanShutdown") == 0) {
          dbus_bool_t b = 1; dbus_message_append_args(rep, DBUS_TYPE_BOOLEAN, &b, DBUS_TYPE_INVALID);
        } else if (strcmp(mem, "GetSessionName") == 0 || strcmp(mem, "GetSessionId") == 0) {
          const char *s = strcmp(mem, "GetSessionId") == 0 ? "1" : "gnome";
          dbus_message_append_args(rep, DBUS_TYPE_STRING, &s, DBUS_TYPE_INVALID);
        } else if (strcmp(mem, "GetValue") == 0) {
          const char *s = "gnome"; dbus_message_append_args(rep, DBUS_TYPE_STRING, &s, DBUS_TYPE_INVALID);
        } else if (strcmp(mem, "GetAll") == 0 || strcmp(mem, "Get") == 0) {
          /* property dict a{sv} */
          DBusMessageIter it, arr;
          dbus_message_iter_init_append(rep, &it);
          dbus_message_iter_open_container(&it, DBUS_TYPE_ARRAY, "{sv}", &arr);
          add_prop(&arr, "SessionName", "gnome");
          add_prop(&arr, "SessionId", "1");
          add_prop(&arr, "User", "root");
          add_prop_b(&arr, "IsSessionRunning", 1);
          add_prop_b(&arr, "CanShutdown", 1);
          add_prop_b(&arr, "CanSuspend", 0);
          add_prop_b(&arr, "IsActive", 1);
          add_prop_u(&arr, "Presence", 0);
          dbus_message_iter_close_container(&it, &arr);
        }
        dbus_connection_send(c, rep, NULL); dbus_message_unref(rep);
        dbus_connection_flush(c);
      }
      dbus_message_unref(m);
    }
  }
}
