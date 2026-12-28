#!/bin/sh
# Removes everything install.sh added. Run with: sudo ./admin/uninstall.sh
PATH=/usr/bin:/bin:/usr/sbin:/sbin; export PATH
[ "$(id -u)" = 0 ] || { echo "Run this with sudo."; exit 1; }
launchctl bootout system/local.mac-watch.snitch 2>/dev/null
rm -f /Library/LaunchDaemons/local.mac-watch.snitch.plist /Library/PrivilegedHelperTools/mac-watch-snitch.sh
rm -f "/Library/Application Support/mac-watch"/traffic-*.csv "/Library/Application Support/mac-watch/history.csv"
rmdir "/Library/Application Support/mac-watch" 2>/dev/null
echo "Removed. You can turn off 'Allow access via Terminal' in Little Snitch."
