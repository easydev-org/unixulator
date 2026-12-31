# fake_* D-Bus stubs (P2.3 — to be retired when the real daemons work)

These are minimal `org.gnome.SessionManager` / `org.freedesktop.login1` /
`org.freedesktop.Accounts` / `org.a11y.Bus` / `org.freedesktop.UDisks2`
responders used by the easyos desktop zones because there is no systemd /
logind / accounts-daemon / at-spi bus in the guest.

Build (inside a rootfs with libdbus-1.so.3 and headers, or on the host with
dbus dev headers):

    gcc -O2 -o fake_session  tools/stubs/fakesession.c   -ldbus-1
    gcc -O2 -o fake_logind   tools/stubs/fakelogind.c    -ldbus-1
    gcc -O2 -o fake_accounts tools/stubs/fake_accounts.c -ldbus-1
    gcc -O2 -o fake_udisks2  tools/stubs/fakeudisks.c    -ldbus-1
    gcc -O2 -o fake_a11y     tools/stubs/fake_a11y.c     -ldbus-1

Retirement conditions (ROADMAP P2.3):
- fake_session: a real `gnome-session` (or systemd1) is available.
- fake_logind: a real logind/seatd seat is available (libseat logind path).
- fake_accounts: accountsservice runs in the zone.
- fake_a11y: real at-spi-bus-launcher answers GetAddress (currently it
  activates but returns no reply → 32 s timeout; stub stays as fast path).
- fake_udisks2: udisks2 runs (enlightenment only).
