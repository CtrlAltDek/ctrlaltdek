#!/bin/sh
# Runs the given command inside a private D-Bus session with a freshly created,
# unlocked GNOME Keyring whose password is random and never written to disk.
# Test containers only: this gives the OS-vault code a real Secret Service.
set -eu
exec dbus-run-session -- sh -c '
  set -eu
  pw=$(od -An -N32 -tx1 /dev/urandom | tr -d " \n")
  printf "%s" "$pw" | gnome-keyring-daemon --unlock --components=secrets >/dev/null
  pw=
  exec "$@"
' keyring "$@"
