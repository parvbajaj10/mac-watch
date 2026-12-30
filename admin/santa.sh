#!/bin/sh
# Optional. Installs Santa, which records every program that runs, and connects it to Mac Watcher.
# Santa starts in Monitor mode: it records, it does not stop programs you use.
# First, without sudo: brew fetch --cask santa
# Run with: sudo ./admin/santa.sh      Undo with: sudo ./admin/santa.sh remove
set -eu
PATH=/usr/bin:/bin:/usr/sbin:/sbin; export PATH
[ "$(id -u)" = 0 ] && [ -n "${SUDO_USER:-}" ] && [ "$SUDO_USER" != root ] || { echo "Run this with sudo from your own account."; exit 1; }
HERE=$(cd "$(dirname "$0")" && pwd); L=local.mac-watch.santa
DIR="/Library/Application Support/mac-watch"; BIN="/Library/PrivilegedHelperTools/mac-watch-santa.sh"; PL="/Library/LaunchDaemons/$L.plist"; APP=/Applications/Santa.app
if [ "${1:-}" = remove ]; then
  launchctl bootout "system/$L" 2>/dev/null || true
  rm -f "$PL" "$BIN" "$DIR/programs.log"
  # The same steps as Santa's own uninstall.sh. macOS may ask you to confirm.
  if [ -d "$APP" ]; then
    "$APP/Contents/MacOS/Santa" --unload-system-extension || true
    for s in bundleservice metricservice syncservice; do launchctl remove "com.northpolesec.santa.$s" 2>/dev/null || true; rm -f "/Library/LaunchDaemons/com.northpolesec.santa.$s.plist"; done
    launchctl asuser "$(id -u "$SUDO_USER")" launchctl remove com.northpolesec.santa 2>/dev/null || true
    rm -rf "$APP"; rm -f /Library/LaunchAgents/com.northpolesec.santa.plist /private/etc/newsyslog.d/com.northpolesec.santa.newsyslog.conf /usr/local/bin/santactl
    pkgutil --forget com.northpolesec.santa >/dev/null 2>&1 || true
  fi
  echo "Santa and its link to Mac Watcher are removed. Santa's old records stay in /var/db/santa."; exit 0
fi
[ -d "$DIR" ] || { echo "Run ./admin/install.sh first."; exit 1; }
if [ ! -d "$APP" ]; then
  THEIRS=$(dscl . -read "/Users/$SUDO_USER" NFSHomeDirectory | sed -n 's/^NFSHomeDirectory: //p')
  DMG=$(ls -t "${THEIRS:?}"/Library/Caches/Homebrew/downloads/*--santa-*.dmg 2>/dev/null | head -1)
  [ -n "$DMG" ] || { echo "Run this first, without sudo: brew fetch --cask santa"; exit 1; }
  T=$(mktemp -d /var/root/santa.XXXXXX); trap 'hdiutil detach "$T/m" >/dev/null 2>&1; rm -rf "$T"' EXIT
  cp "$DMG" "$T/s.dmg"; mkdir "$T/m"; hdiutil attach "$T/s.dmg" -nobrowse -readonly -mountpoint "$T/m" >/dev/null      # our own copy, so nobody can swap it after the check
  PKG=$(ls "$T"/m/santa-*.pkg)
  S=$(pkgutil --check-signature "$PKG"); echo "$S" | grep -q "1. Developer ID Installer: North Pole Security, Inc. (ZMCG7MLDV9)" && spctl -a -t install "$PKG" || { echo "Santa's signature did not check out. Stopped."; exit 1; }
  installer -pkg "$PKG" -target /
fi
install -d -m 755 /Library/PrivilegedHelperTools; install -o root -g wheel -m 755 "$HERE/santa-helper.sh" "$BIN"
cat > "$PL" <<P
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict><key>Label</key><string>$L</string>
<key>ProgramArguments</key><array><string>/bin/sh</string><string>$BIN</string></array>
<key>RunAtLoad</key><true/><key>KeepAlive</key><true/></dict></plist>
P
chown root:wheel "$PL"; chmod 644 "$PL"
launchctl bootout "system/$L" 2>/dev/null || true
launchctl bootstrap system "$PL"
echo
echo "Installed. Two switches are left, both in System Settings:"
echo "  1. General, Login Items & Extensions, Endpoint Security Extensions: turn on Santa"
echo "  2. Privacy & Security, Full Disk Access: turn on Santa (com.northpolesec.santa.daemon)"
