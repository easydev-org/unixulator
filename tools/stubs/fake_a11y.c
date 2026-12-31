/* fake_a11y — minimal org.a11y.Bus stub on the session bus. Answers GetAddress
 * with an error immediately so GTK disables accessibility instead of blocking
 * 25 s waiting for the real at-spi bus launcher. */
#define _GNU_SOURCE
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <dbus/dbus.h>
int main(void){
  DBusError err; dbus_error_init(&err);
  DBusConnection *c = dbus_bus_get(DBUS_BUS_SESSION, &err);
  if (!c) { fprintf(stderr,"fake_a11y: no bus\n"); return 1; }
  dbus_bus_request_name(c, "org.a11y.Bus", DBUS_NAME_FLAG_REPLACE_EXISTING, &err);
  fprintf(stderr, "fake_a11y: up\n");
  for (;;) {
    dbus_connection_read_write(c, 1000);
    DBusMessage *m;
    while ((m = dbus_connection_pop_message(c))) {
      if (dbus_message_get_type(m) == DBUS_MESSAGE_TYPE_METHOD_CALL) {
        const char *mem = dbus_message_get_member(m);
        DBusMessage *r;
        if (mem && strcmp(mem, "GetAddress") == 0) {
          r = dbus_message_new_error(m, "org.freedesktop.DBus.Error.NotSupported", "accessibility disabled");
        } else {
          r = dbus_message_new_method_return(m);
        }
        dbus_connection_send(c, r, NULL); dbus_message_unref(r);
        dbus_connection_flush(c);
      }
      dbus_message_unref(m);
    }
  }
}
