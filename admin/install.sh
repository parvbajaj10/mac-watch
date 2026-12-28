#!/bin/sh
# Optional. Adds app-to-hostname detail, blocked connections and history from Little Snitch.
# First turn on: Little Snitch > Settings > Security > Allow access via Terminal
# Run with: sudo ./admin/install.sh      Undo with: sudo ./admin/uninstall.sh
set -eu
PATH=/usr/bin:/bin:/usr/sbin:/sbin; export PATH
[ "$(id -u)" = 0 ] && [ -n "${SUDO_USER:-}" ] && [ "$SUDO_USER" != root ] || { echo "Run this with sudo from your own account."; exit 1; }
HERE=$(cd "$(dirname "$0")" && pwd)
LS="/Applications/Little Snitch.app/Contents/Components/littlesnitch"
codesign --verify --strict -R '=anchor apple generic and certificate leaf[subject.OU] = "MLZF7K7B5R"' "$LS" || { echo "Little Snitch's signature did not check out. Stopped."; exit 1; }
B=$(date -v-30d "+%Y-%m-%d %H:%M:%S"); E=$(date "+%Y-%m-%d %H:%M:%S")
DIR="/Library/Application Support/mac-watch"; BIN="/Library/PrivilegedHelperTools/mac-watch-snitch.sh"; PL="/Library/LaunchDaemons/local.mac-watch.snitch.plist"
mkdir -p "$DIR" /Library/PrivilegedHelperTools; chown root:wheel "$DIR"; chmod 700 "$DIR"; chmod -N "$DIR"
chmod +a "user:$SUDO_USER allow list,search,readattr,readextattr,readsecurity,read,execute,file_inherit,directory_inherit" "$DIR"
"$LS" log-traffic -b "$B" -e "$E" > "$DIR/history.csv" || { echo "Little Snitch refused. Is 'Allow access via Terminal' turned on?"; exit 1; }
install -o root -g wheel -m 755 "$HERE/snitch-helper.sh" "$BIN"
cat > "$PL" <<P
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict><key>Label</key><string>local.mac-watch.snitch</string>
<key>ProgramArguments</key><array><string>/bin/sh</string><string>$BIN</string></array>
<key>RunAtLoad</key><true/><key>KeepAlive</key><true/></dict></plist>
P
chown root:wheel "$PL"; chmod 644 "$PL"
launchctl bootout system/local.mac-watch.snitch 2>/dev/null || true
launchctl bootstrap system "$PL"
echo "Installed. Last step, without sudo:  ./mac-watch import '$DIR/history.csv'"
