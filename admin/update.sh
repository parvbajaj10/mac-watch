#!/bin/sh
# Puts the newest versions of the two helpers in place and deletes the history file that was already imported.
# Run with: sudo ./admin/update.sh
set -eu
PATH=/usr/bin:/bin:/usr/sbin:/sbin; export PATH
[ "$(id -u)" = 0 ] || { echo "Run this with sudo."; exit 1; }
HERE=$(cd "$(dirname "$0")" && pwd)
rm -f "/Library/Application Support/mac-watch/history.csv"      # 30 days of history, already imported
for n in snitch santa; do
  BIN="/Library/PrivilegedHelperTools/mac-watch-$n.sh"
  [ -f "$BIN" ] || continue
  sh -n "$HERE/$n-helper.sh"
  install -o root -g wheel -m 755 "$HERE/$n-helper.sh" "$BIN"
  launchctl kickstart -k "system/local.mac-watch.$n"
  echo "Updated: $n"
done
