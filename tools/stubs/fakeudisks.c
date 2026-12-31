/* fake_udisks2 — minimal org.freedesktop.UDisks2 / UDisks stub on the system
 * bus, so enlightenment_fm's StartServiceByName callback doesn't hang/abort. */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <dbus/dbus.h>

static DBusMessage *handle(DBusConnection *c, DBusMessage *m) {
  const char *mem = dbus_message_get_member(m);
  const char *iface = dbus_message_get_interface(m);
  DBusMessage *r = dbus_message_new_method_return(m);
  if (!mem) return r;
  if (strcmp(mem, "EnumerateDevices") == 0) {
    DBusMessageIter it, arr;
    dbus_message_iter_init_append(r, &it);
    dbus_message_iter_open_container(&it, DBUS_TYPE_ARRAY, "o", &arr);
    dbus_message_iter_close_container(&it, &arr);
  } else if (strcmp(mem, "GetManagedObjects") == 0) {
    DBusMessageIter it, arr;
    dbus_message_iter_init_append(r, &it);
    dbus_message_iter_open_container(&it, DBUS_TYPE_ARRAY, "{oa{sv}}", &arr);
    dbus_message_iter_close_container(&it, &arr);
  } else if (strcmp(mem, "Get") == 0) {
    /* unknown property: return empty variant */
    DBusMessageIter it;
    dbus_message_iter_init_append(r, &it);
    DBusMessageIter var;
    dbus_message_iter_open_container(&it, DBUS_TYPE_VARIANT, "s", &var);
    const char *s = "";
    dbus_message_iter_append_basic(&var, DBUS_TYPE_STRING, &s);
    dbus_message_iter_close_container(&it, &var);
  } else if (strcmp(mem, "GetAll") == 0) {
    DBusMessageIter it, arr;
    dbus_message_iter_init_append(r, &it);
    dbus_message_iter_open_container(&it, DBUS_TYPE_ARRAY, "{sv}", &arr);
    dbus_message_iter_close_container(&it, &arr);
  } else if (strcmp(mem, "Introspect") == 0) {
    const char *x = "<node/>";
    dbus_message_append_args(r, DBUS_TYPE_STRING, &x, DBUS_TYPE_INVALID);
  }
  (void)c; (void)iface;
  return r;
}
int main(void) {
  DBusError err; dbus_error_init(&err);
  DBusConnection *c = dbus_bus_get(DBUS_BUS_SYSTEM, &err);
  if (!c) { fprintf(stderr, "fake_udisks2: no system bus: %s\n", err.message ? err.message : "?"); return 1; }
  dbus_bus_request_name(c, "org.freedesktop.UDisks2", 0, &err);
  dbus_bus_request_name(c, "org.freedesktop.UDisks", 0, &err);
  fprintf(stderr, "fake_udisks2: up\n");
  for (;;) {
    dbus_connection_read_write(c, 1000);
    DBusMessage *m;
    while ((m = dbus_connection_pop_message(c))) {
      if (dbus_message_get_type(m) == DBUS_MESSAGE_TYPE_METHOD_CALL && dbus_message_get_member(m)) {
        DBusMessage *r = handle(c, m);
        dbus_connection_send(c, r, NULL); dbus_message_unref(r);
      }
      dbus_message_unref(m);
    }
  }
}
