#!/bin/sh
# Runs as root. Its only job: save Little Snitch's traffic log to a file the owner can read.
# It takes no input, opens no port and changes no Little Snitch setting.
PATH=/usr/bin:/bin; export PATH; umask 077
DIR="/Library/Application Support/mac-watch"
LS="/Applications/Little Snitch.app/Contents/Components/littlesnitch"
# True while the person at this Mac has switched Mac Watcher off. macOS itself keeps that, so there is no file somebody could plant.
off() { u=$(stat -f %u /dev/console); [ "$u" != 0 ] && launchctl print-disabled "gui/$u" 2>/dev/null | grep -Eq '"local\.mac-watch" => (disabled|true)'; }
trap 'kill $P 2>/dev/null; exit 0' TERM INT
while :; do
  while off; do sleep 20 & P=$!; wait $P; done
  find "$DIR" -maxdepth 1 -name history.csv -mtime +0 -delete 2>/dev/null       # only needed once, for the import
  # Checked before every start, because this runs as root: only Little Snitch itself, unchanged since its maker signed it.
  if ! codesign --verify --strict -R '=anchor apple generic and certificate leaf[subject.OU] = "MLZF7K7B5R"' "$LS" 2>/dev/null; then sleep 60 & P=$!; wait $P; continue; fi
  began=$(date +%s)
  "$LS" log-traffic --stream > "$DIR/traffic-$(date +%Y%m%d%H%M%S).csv" 2>/dev/null &
  P=$!
  n=0; while [ $n -lt 360 ] && kill -0 $P 2>/dev/null && ! off; do sleep 10 & wait $!; n=$((n+1)); done
  kill $P 2>/dev/null; wait $P 2>/dev/null
  ls -t "$DIR"/traffic-*.csv 2>/dev/null | tail -n +3 | while IFS= read -r f; do rm -f "$f"; done   # keep the last two hours
  [ $(( $(date +%s) - began )) -gt 60 ] || sleep 5       # no pause after a normal hour, so almost nothing is missed
done
