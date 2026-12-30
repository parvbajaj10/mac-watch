#!/bin/sh
# Runs as root. Its only job: from Santa's record of every program that runs, copy the few without a known developer
# (and any that Santa blocked), and who opened a file with saved passwords or cookies, to a file the owner can read. What was typed after a program's name is always removed.
PATH=/usr/bin:/bin; export PATH; umask 077
OUT="/Library/Application Support/mac-watch/programs.log"; LOG=/var/db/santa/santa.log
# True while the person at this Mac has switched Mac Watcher off. macOS itself keeps that, so there is no file somebody could plant.
off() { u=$(stat -f %u /dev/console); [ "$u" != 0 ] && launchctl print-disabled "gui/$u" 2>/dev/null | grep -Eq '"local\.mac-watch" => (disabled|true)'; }
trap 'kill $P $W 2>/dev/null; rm -f "$F"; exit 0' TERM INT; W=; F=/var/run/mac-watch-santa.none
while off || [ ! -f "$LOG" ]; do sleep 30 & P=$!; wait $P; done
mkfifo -m 600 "/var/run/mac-watch-santa.$$"; F="/var/run/mac-watch-santa.$$"
tail -n 5000 -F "$LOG" > "$F" 2>/dev/null & P=$!
( while ! off; do sleep 20; done; kill $P ) 2>/dev/null & W=$!          # switched off: this ends here, macOS starts it again, and it waits above
SIZE=0; [ -f "$OUT" ] && SIZE=$(stat -f %z "$OUT")
# Each program is written once an hour at most, and the file starts again at 5 MB.
awk -v out="$OUT" -v size="$SIZE" -v max="${MAX:-5000000}" '
/ action=EXEC\|/ {
  sub(/\|args=.*/, ""); stopped = /\|decision=DENY/
  if (/\|cert_cn=/ && !stopped) next
  hour = substr($0, 2, 13); if (hour != now) { split("", seen); now = hour }
  path = $0; sub(/.*\|path=/, "", path); sub(/\|.*/, "", path)
  if ((path, stopped) in seen) next
  seen[path, stopped] = 1
  if (size > max) { close(out); printf "" > out; close(out); size = 0 }
  print >> out; fflush(out); size += length($0) + 1
}
/ action=FILE_ACCESS\|/ && /\|policy_name=MacWatch/ {
  hour = substr($0, 2, 13); if (hour != now) { split("", seen); now = hour }
  who = $0; sub(/.*\|processpath=/, "", who); sub(/\|.*/, "", who); what = $0; sub(/.*\|policy_name=/, "", what); sub(/\|access_type=.*/, "", what)      # browser and file: cookies and passwords are two things
  if ((who, what) in seen) next
  seen[who, what] = 1
  if (size > max) { close(out); printf "" > out; close(out); size = 0 }
  print >> out; fflush(out); size += length($0) + 1
}' < "$F"
kill $W 2>/dev/null; rm -f "$F"
