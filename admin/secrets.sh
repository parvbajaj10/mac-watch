#!/bin/sh
# Optional, needs Santa (./admin/santa.sh). Lets Santa write down which programs open the files where browsers keep saved
# passwords and cookies. It only records, it never blocks, and what is in those files is never read.
# Run with: sudo ./admin/secrets.sh      Undo with: sudo ./admin/secrets.sh remove
set -eu
PATH=/usr/bin:/bin:/usr/sbin:/sbin; export PATH
[ "$(id -u)" = 0 ] && [ -n "${SUDO_USER:-}" ] && [ "$SUDO_USER" != root ] || { echo "Run this with sudo from your own account."; exit 1; }
HERE=$(cd "$(dirname "$0")" && pwd); DIR="/Library/Application Support/mac-watch"; TO="$DIR/secrets.plist"
if [ "${1:-}" = remove ]; then rm -f "$TO"; echo "Santa stops watching within ten minutes. Now remove the profile \"Mac Watcher: Santa\" in System Settings, General, Device Management."; exit 0; fi
[ -d "$DIR" ] && [ -d /Applications/Santa.app ] || { echo "Set up Santa first: sudo ./admin/santa.sh"; exit 1; }
plutil -lint "$HERE/secrets.plist" >/dev/null; plutil -lint "$HERE/santa.mobileconfig" >/dev/null
install -o root -g wheel -m 644 "$HERE/secrets.plist" "$TO"
"$HERE/update.sh"
launchctl asuser "$(id -u "$SUDO_USER")" sudo -u "$SUDO_USER" open "$HERE/santa.mobileconfig"
echo
echo "One step is left. macOS only takes it from you:"
echo "  System Settings, General, Device Management: open \"Mac Watcher: Santa\" and click Install."
