/* fake_accounts — minimal org.freedesktop.Accounts stub on the system bus for
 * treeland (deepin) UserModel: ListCachedUsers / FindUserById / FindUserByName /
 * GetUser + User object properties. */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <dbus/dbus.h>
#include <pwd.h>

static const char *PATH_ACCOUNTS = "/org/freedesktop/Accounts";
static const char *PATH_USER0 = "/org/freedesktop/Accounts/User0";
static const char *PATH_USER1000 = "/org/freedesktop/Accounts/User1000";

static void send_reply(DBusConnection *c, DBusMessage *r) {
  dbus_connection_send(c, r, NULL);
  dbus_message_unref(r);
}

static DBusMessage *reply_users_list(DBusMessage *m, int only_cached) {
  DBusMessage *r = dbus_message_new_method_return(m);
  DBusMessageIter it, arr;
  dbus_message_iter_init_append(r, &it);
  dbus_message_iter_open_container(&it, DBUS_TYPE_ARRAY, "o", &arr);
  const char *p = PATH_USER1000;
  dbus_message_iter_append_basic(&arr, DBUS_TYPE_OBJECT_PATH, &p);
  dbus_message_iter_close_container(&it, &arr);
  return r;
}

static void prop_dict(DBusMessageIter *arr, const char *key, char sig, const void *val) {
  DBusMessageIter ent, var;
  dbus_message_iter_open_container(arr, DBUS_TYPE_DICT_ENTRY, NULL, &ent);
  dbus_message_iter_append_basic(&ent, DBUS_TYPE_STRING, &key);
  dbus_message_iter_open_container(&ent, DBUS_TYPE_VARIANT, (char[]){sig, 0}, &var);
  switch (sig) {
    case 's': { const char *s = (const char *)val; dbus_message_iter_append_basic(&var, DBUS_TYPE_STRING, &s); break; }
    case 't': dbus_message_iter_append_basic(&var, DBUS_TYPE_UINT64, val); break;
    case 'i': dbus_message_iter_append_basic(&var, DBUS_TYPE_INT32, val); break;
    case 'b': dbus_message_iter_append_basic(&var, DBUS_TYPE_BOOLEAN, val); break;
  }
  dbus_message_iter_close_container(&ent, &var);
  dbus_message_iter_close_container(arr, &ent);
}

static DBusMessage *reply_user_all(DBusMessage *m) {
  DBusMessage *r = dbus_message_new_method_return(m);
  DBusMessageIter it, arr;
  dbus_message_iter_init_append(r, &it);
  dbus_message_iter_open_container(&it, DBUS_TYPE_ARRAY, "{sv}", &arr);
  const char *user = "deepin", *real = "Deepin User", *home = "/home/deepin", *shell = "/bin/bash";
  const char *icon = "", *hint = "", *locale = "en_US.UTF-8", *session = "treeland", *bg = "";
  dbus_uint64_t uid = 1000;
  dbus_int32_t atype = 0;
  dbus_bool_t f = 0, t = 1;
  prop_dict(&arr, "Uid", 't', &uid);
  prop_dict(&arr, "UserName", 's', user);
  prop_dict(&arr, "RealName", 's', real);
  prop_dict(&arr, "HomeDir", 's', home);
  prop_dict(&arr, "Shell", 's', shell);
  prop_dict(&arr, "IconFile", 's', icon);
  prop_dict(&arr, "AccountType", 'i', &atype);
  prop_dict(&arr, "Locked", 'b', &f);
  prop_dict(&arr, "AutomaticLogin", 'b', &f);
  prop_dict(&arr, "NoPasswdLogin", 'b', &t);
  prop_dict(&arr, "PasswordHint", 's', hint);
  prop_dict(&arr, "Locale", 's', locale);
  prop_dict(&arr, "XSession", 's', session);
  prop_dict(&arr, "DesktopBackground", 's', bg);
  dbus_message_iter_close_container(&it, &arr);
  return r;
}

static DBusMessage *reply_user_get(DBusMessage *m, const char *iface, const char *prop) {
  DBusMessage *r = dbus_message_new_method_return(m);
  DBusMessageIter it, var;
  const char *user = "deepin", *real = "Deepin User", *home = "/home/deepin", *shell = "/bin/bash";
  const char *icon = "", *hint = "", *locale = "en_US.UTF-8", *session = "treeland", *bg = "";
  dbus_uint64_t uid = 1000;
  dbus_int32_t atype = 0;
  dbus_bool_t f = 0, t = 1;
  dbus_message_iter_init_append(r, &it);
  (void)iface;
  if (!strcmp(prop, "Uid")) { dbus_message_iter_open_container(&it, DBUS_TYPE_VARIANT, "t", &var); dbus_message_iter_append_basic(&var, DBUS_TYPE_UINT64, &uid); dbus_message_iter_close_container(&it, &var); }
  else if (!strcmp(prop, "UserName")) { dbus_message_iter_open_container(&it, DBUS_TYPE_VARIANT, "s", &var); dbus_message_iter_append_basic(&var, DBUS_TYPE_STRING, &user); dbus_message_iter_close_container(&it, &var); }
  else if (!strcmp(prop, "RealName")) { dbus_message_iter_open_container(&it, DBUS_TYPE_VARIANT, "s", &var); dbus_message_iter_append_basic(&var, DBUS_TYPE_STRING, &real); dbus_message_iter_close_container(&it, &var); }
  else if (!strcmp(prop, "HomeDir")) { dbus_message_iter_open_container(&it, DBUS_TYPE_VARIANT, "s", &var); dbus_message_iter_append_basic(&var, DBUS_TYPE_STRING, &home); dbus_message_iter_close_container(&it, &var); }
  else if (!strcmp(prop, "Shell")) { dbus_message_iter_open_container(&it, DBUS_TYPE_VARIANT, "s", &var); dbus_message_iter_append_basic(&var, DBUS_TYPE_STRING, &shell); dbus_message_iter_close_container(&it, &var); }
  else if (!strcmp(prop, "IconFile")) { dbus_message_iter_open_container(&it, DBUS_TYPE_VARIANT, "s", &var); dbus_message_iter_append_basic(&var, DBUS_TYPE_STRING, &icon); dbus_message_iter_close_container(&it, &var); }
  else if (!strcmp(prop, "AccountType")) { dbus_message_iter_open_container(&it, DBUS_TYPE_VARIANT, "i", &var); dbus_message_iter_append_basic(&var, DBUS_TYPE_INT32, &atype); dbus_message_iter_close_container(&it, &var); }
  else if (!strcmp(prop, "Locked")) { dbus_message_iter_open_container(&it, DBUS_TYPE_VARIANT, "b", &var); dbus_message_iter_append_basic(&var, DBUS_TYPE_BOOLEAN, &f); dbus_message_iter_close_container(&it, &var); }
  else if (!strcmp(prop, "AutomaticLogin")) { dbus_message_iter_open_container(&it, DBUS_TYPE_VARIANT, "b", &var); dbus_message_iter_append_basic(&var, DBUS_TYPE_BOOLEAN, &f); dbus_message_iter_close_container(&it, &var); }
  else if (!strcmp(prop, "NoPasswdLogin")) { dbus_message_iter_open_container(&it, DBUS_TYPE_VARIANT, "b", &var); dbus_message_iter_append_basic(&var, DBUS_TYPE_BOOLEAN, &t); dbus_message_iter_close_container(&it, &var); }
  else if (!strcmp(prop, "PasswordHint")) { dbus_message_iter_open_container(&it, DBUS_TYPE_VARIANT, "s", &var); dbus_message_iter_append_basic(&var, DBUS_TYPE_STRING, &hint); dbus_message_iter_close_container(&it, &var); }
  else if (!strcmp(prop, "Locale")) { dbus_message_iter_open_container(&it, DBUS_TYPE_VARIANT, "s", &var); dbus_message_iter_append_basic(&var, DBUS_TYPE_STRING, &locale); dbus_message_iter_close_container(&it, &var); }
  else if (!strcmp(prop, "XSession")) { dbus_message_iter_open_container(&it, DBUS_TYPE_VARIANT, "s", &var); dbus_message_iter_append_basic(&var, DBUS_TYPE_STRING, &session); dbus_message_iter_close_container(&it, &var); }
  else if (!strcmp(prop, "DesktopBackground")) { dbus_message_iter_open_container(&it, DBUS_TYPE_VARIANT, "s", &var); dbus_message_iter_append_basic(&var, DBUS_TYPE_STRING, &bg); dbus_message_iter_close_container(&it, &var); }
  else { dbus_message_unref(r); return NULL; }
  return r;
}

int main(void) {
  DBusError err; dbus_error_init(&err);
  DBusConnection *c = dbus_bus_get(DBUS_BUS_SYSTEM, &err);
  if (!c) { fprintf(stderr, "fake_accounts: no system bus: %s\n", err.message ? err.message : "?"); return 1; }
  dbus_bus_request_name(c, "org.freedesktop.Accounts", 0, &err);
  if (dbus_error_is_set(&err)) { fprintf(stderr, "fake_accounts: name: %s\n", err.message); return 1; }
  fprintf(stderr, "fake_accounts: up on %s\n", getenv("DBUS_SYSTEM_BUS_ADDRESS"));
  for (;;) {
    dbus_connection_read_write(c, 1000);
    DBusMessage *m;
    while ((m = dbus_connection_pop_message(c))) {
      const char *iface = dbus_message_get_interface(m);
      const char *member = dbus_message_get_member(m);
      const char *path = dbus_message_get_path(m);
      if (dbus_message_get_type(m) == DBUS_MESSAGE_TYPE_METHOD_CALL && iface && member) {
        fprintf(stderr, "fake_accounts: call path=%s iface=%s member=%s\n", path?path:"?", iface, member);
        if (!strcmp(iface, "org.freedesktop.Accounts") && !strcmp(member, "ListCachedUsers")) {
          send_reply(c, reply_users_list(m, 1));
        } else if (!strcmp(iface, "org.freedesktop.Accounts") && (!strcmp(member, "FindUserById") || !strcmp(member, "FindUserByName") || !strcmp(member, "GetUser"))) {
          DBusMessage *r = dbus_message_new_method_return(m);
          const char *p = PATH_USER1000;
          dbus_message_append_args(r, DBUS_TYPE_OBJECT_PATH, &p, DBUS_TYPE_INVALID);
          send_reply(c, r);
        } else if (!strcmp(iface, "org.freedesktop.DBus.Properties") && (!strcmp(member, "GetAll"))) {
          send_reply(c, reply_user_all(m));
        } else if (!strcmp(iface, "org.freedesktop.DBus.Properties") && !strcmp(member, "Get")) {
          const char *s1 = NULL, *s2 = NULL;
          dbus_message_get_args(m, NULL, DBUS_TYPE_STRING, &s1, DBUS_TYPE_STRING, &s2, DBUS_TYPE_INVALID);
          DBusMessage *r = (s2 && path && strstr(path, "User")) ? reply_user_get(m, s1, s2) : NULL;
          if (r) send_reply(c, r); else send_reply(c, dbus_message_new_method_return(m));
        } else if (!strcmp(iface, "org.freedesktop.DBus.Introspectable")) {
          const char *xml = "<!DOCTYPE node PUBLIC \"-//freedesktop//DTD D-BUS Object Introspection 1.0//EN\" \"http://www.freedesktop.org/standards/dbus/1.0/introspect.dtd\"><node/>";
          DBusMessage *r = dbus_message_new_method_return(m);
          dbus_message_append_args(r, DBUS_TYPE_STRING, &xml, DBUS_TYPE_INVALID);
          send_reply(c, r);
        } else if (!strcmp(iface, "org.freedesktop.DBus.Peer")) {
          send_reply(c, dbus_message_new_method_return(m));
        } else {
          send_reply(c, dbus_message_new_method_return(m));
        }
      }
      dbus_message_unref(m);
    }
    dbus_connection_flush(c);
  }
}
