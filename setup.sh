#!/bin/sh
# First run: downloads the offline location list (about 92 MB) and prepares it. The app renews it each month.
# Needs no administrator. Nothing is installed outside this folder.
set -eu; cd "$(dirname "$0")"
[ "$(uname)" = Darwin ] || { echo "Mac Watcher needs macOS."; exit 1; }
/usr/bin/python3 -c "" 2>/dev/null || { echo "Install Apple's command line tools first: xcode-select --install"; exit 1; }
mkdir -p data/raw; chmod 700 data
for n in city asn; do
  for m in $(date +%Y-%m) $(date -v-1m +%Y-%m); do      # the new list can be a day or two late
    echo "Downloading the $n list of $m from db-ip.com"
    curl -fL --progress-bar -o "data/raw/$n.part" "https://download.db-ip.com/free/dbip-$n-lite-$m.csv.gz" && break
  done
  gzip -t "data/raw/$n.part"; mv "data/raw/$n.part" "data/raw/$n.csv.gz"
done
echo "Preparing them, this takes a minute"; /usr/bin/python3 -m macwatch.geo
if [ ! -d "Mac Watch.app" ]; then ./helper/build.sh || echo "The companion app was not built. Everything works without it, except notifications, your city and the permission list."; fi
echo "Ready. Start it with: ./mac-watch"
