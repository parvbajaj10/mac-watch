# Mac Watcher

[![License: MIT](https://img.shields.io/badge/license-MIT-green)](LICENSE)

**See where your Mac talks to, live on a globe, and get told when something new or dangerous happens.** Every app's traffic, first contacts, known malware sites, new startup items, new permissions, camera and microphone use, and out of date software with known security holes. It runs on your Mac only: no account, no cloud, no telemetry. It uses Python's standard library, SQLite and a hand-written WebGL2 globe, with no packages to install.

![The live globe](docs/globe.jpg)

| What to do about each finding | On your iPhone |
|---|---|
| ![The review tab](docs/review.jpg) | <img src="docs/iphone.jpg" alt="The page on an iPhone" width="240"> |

![Updates and known security holes](docs/updates.jpg)

All pictures show invented data, from `tools/demo.py`.

## Start

You need macOS 13 or newer and Apple's command line tools (`xcode-select --install`). Developed and used on macOS 15.

    git clone https://github.com/parvbajaj10/mac-watch && cd mac-watch
    ./setup.sh                                  about 92 MB of offline location data, needs no administrator
    /usr/bin/python3 tools/demo.py              optional: look around with invented data first
    ./mac-watch                                 start it and open the page. The window can be closed

    ./mac-watch stop                            stop it
    ./mac-watch login on                        start at every login (off to undo)
    ./mac-watch phone on                        see it on your own iPhone and iPad through Tailscale (off to undo)
    ./mac-watch test-alert                      check that notifications reach you

Keys: `f` full screen, `r` replay the day, `b` board. Drag to spin, scroll to zoom, double click to return home.

`setup.sh` also builds the small companion app, `Mac Watch.app`. Turn it on under System Settings, Privacy & Security, Full Disk Access if you want to hear about new app permissions.

## What works with what

| You have | You get |
|---|---|
| Only macOS | Apps, places, amounts, first contacts, malware addresses, camera, microphone and screen use, startup items, permissions, open doors, Wi-Fi |
| [Little Snitch](https://www.obdev.at/products/littlesnitch/) | Also site names, malware sites, blocked and incoming connections, 30 days of history |
| [Micro Snitch](https://www.obdev.at/products/microsnitch/) | Also a camera or microphone that switches on without a named app |
| [Santa](https://northpole.dev) | Also programs without a known developer that ran, online or not |
| [KnockKnock](https://objective-see.org/products/knockknock.html) | Also rare kinds of startup items |
| [Homebrew](https://brew.sh) | Also a list of outdated tools and their known security holes, with Update buttons |
| [OSV-Scanner](https://github.com/google/osv-scanner) | Also known holes in your Python and Node packages |
| [Tailscale](https://tailscale.com) | The page on your iPhone and iPad, and their traffic while you watch |
| [Claude Code](https://claude.com/claude-code) | The optional "Ask Claude" button |

## What it cannot do

It watches and tells; it does not block. It sees who an app talks to, not what is said. A program with administrator rights can hide from it or switch it off. It is a personal tool and has had no independent security review.

## What you see
- **Green** streaks are allowed traffic, **white** is an app's first contact with a company, **red** is blocked or known malware.
- A streak leaving home is data sent. A dimmer one arriving is data received.
- Orbiting lights are your busiest apps. Your devices ride the outer shell.
- A beam from an app to home is traffic served from near you. Its exact server location is not known, so no landing point is invented.
- A country turns red if a blocked or malware address there was contacted in the last 30 minutes.

## Site log for iPhone and iPad
Optional. Shows which sites your iPhone and iPad looked up, on Wi-Fi and on mobile data, also for the hours when this Mac was off. No app to install, no Apple developer fee, and nothing passes through this Mac.

It uses [NextDNS](https://nextdns.io), a DNS service with a free plan. NextDNS writes down each lookup, Mac Watcher collects the list and checks it against the malware lists. You see sites and times only: no amounts, and app names are guesses. NextDNS sees the names of the sites those devices visit, so decide whether you are fine with that.

1. Make a NextDNS account. Under Settings, choose how long it keeps logs and turn on Cache Boost and CNAME Flattening, which save lookups. To only watch, turn off the blocklists under Security and Privacy.
2. Create a file `.env` in this folder with `NEXTDNS_PROFILE=` and your profile's ID, and `NEXTDNS_API_KEY=` and the key from your NextDNS account page, each on its own line. Then run `chmod 600 .env`. Git ignores the file. You can leave the key out and keep it in the Keychain instead: `security add-generic-password -U -s mac-watch-nextdns -a nextdns -w`.
3. Make one profile per device at [apple.nextdns.io](https://apple.nextdns.io) and install it on that device. The device name must contain `iPhone` or `iPad`. Under More options, exclude Apple's own sites: `apple.com, icloud.com, aaplimg.com, apple-dns.net, mzstatic.com, cdn-apple.com, icloud-content.com, apple-cloudkit.com, apple.news`. In a short test they were about a third of all lookups and say little.
4. If you open Mac Watcher on the phone through Tailscale, add a rewrite in NextDNS under Settings: your Mac's full Tailscale name, pointing to its Tailscale address. Without it the phone asks NextDNS for that name and the page no longer opens.

The free plan covers 300,000 lookups a month. Details shows how many you used. Past the limit only the log pauses; the internet on your devices keeps working.

## How places are worked out
1. The address is looked up in an offline copy of DB-IP Lite.
2. The reply time is checked against the speed of light in fibre. If a "San Francisco" server answers in 13 ms, it is not in San Francisco, and it is shown as near you.
3. Home comes from macOS Location Services through `Mac Watch.app`, rounded to about 1 km. The same app reads which apps you allowed to use the camera, files and so on, so it needs Full Disk Access. After rebuilding it, switch that off and on again.

IP locations are estimates: usually right for the country, less so for the city.

## First contact
For the first 24 hours it learns and stays quiet. After that it flags a new app going online, and a known app contacting a new company or country.
Browsers and developer tools are skipped, because they contact whatever you ask them to. Malware is flagged from the first second, in every app.

## Alerts
Known malware, remote connections and unsigned programs that set themselves to start by themselves notify you at once. Everything else is bundled, at most every 4 hours.
Each finding on the board says what to do. "Expected" keeps it quiet from now on. "Hide" puts it away until it happens again.
Background services that come with one app share one card. If you have had that developer on this Mac for over a week, they only get a line in the log, unless the service is started in an unusual way. Unsigned ones always get an urgent card of their own.
An alert counts as delivered only when the companion app has received it.

## History
Every day that is still kept, with its busiest apps, places, findings, camera and microphone use, and log. "Replay this day" plays it on the globe. The top shows your last 7 days in a few lines: what is new, what sent the most, what was flagged. Search finds which app contacted a site or company, on this Mac and on your devices. The answers never leave this Mac.

## Explain
Every company under Apps, and most findings, have an Explain button. It first shows what this Mac knows. "Ask Claude" then sends exactly
the text shown, through Claude Code and your own Claude plan, with no tools and no access to files. Claude Code adds your account email, macOS version
and the date. Websites opened in a browser, your account name and what was typed after a program's name are never included. Answers are saved here, so the same question is not sent twice.

## Malware lists
Confirmed, shown red: Feodo Tracker, Spamhaus DROP, URLhaus. Possible, for review only: C2IntelFeeds. All are compared on this Mac.
URLhaus lists host names, so it only works once the Little Snitch helper is installed. Mac watch flags, Little Snitch blocks: see the Blocking tab.
DROP list (c) The Spamhaus Project.

## Optional: Little Snitch detail
Adds host names, blocked connections and up to 30 days of history. Read `admin/install.sh` first, it is short.

    sudo ./admin/install.sh
    sudo ./admin/uninstall.sh

After a change to the two helpers: `sudo ./admin/update.sh`. It also deletes the history file that was already imported. The helper checks Little Snitch's signature before every start.

## Who can open the page
Your own browsers on this Mac just open the page. Other programs, other accounts and websites are refused. A browser that is not recognised gets in once you type `mac-watch`. Your iPhone and iPad come in through Tailscale and notice nothing. The key is in `data/key`; delete it and restart to lock everyone out.

## On your iPhone and iPad
`mac-watch phone on`, then open the address it prints in Safari with Tailscale on, Share, Add to Home Screen. Layouts are made for large iPhones and 11-inch iPads, both ways up. It is plain http on purpose: Tailscale already encrypts it, and an https certificate would put this Mac's name in a public register. The Mac has to be awake and mac-watch running. Notifications appear only on the Mac.

Each of your Tailscale devices is a light on the outer ring. Grey and still means not connected. Tap one to see its own view.

**Live iPhone and iPad view.** Once per device: connect it by cable, tap Trust, and in Finder turn on "Show this iPhone when on Wi-Fi". Nothing is installed on it.
- By cable: apps, places and amounts, from iOS's own packet recorder. Only headers are read; content is never kept.
- On the same Wi-Fi: apps and amounts, from the data-use lines of the device's log. iOS refuses the recorder without a cable, so places are the ones last seen by cable.
- Away from home, optional: let the device use this Mac as its Tailscale exit node while you watch. You then see sites, places and amounts on any network. App names are guesses from what the cable showed and are marked "probably". The more you use it by cable with this view open, on either device, the more names it knows; the rest say "App not known". The steps are under Details, "Watch it away from home". Set Exit Node back to None afterwards: if the Mac sleeps, the device has no internet until you do.

- It records only while that view is open, and stops 30 seconds after.
- Optional: Details can add the last 7 days from Apple's App Privacy Report, a file you export by hand.
- Optional: a site log that works day and night, away from home too, without a cable. See [Site log](#site-log-for-iphone-and-ipad).

## It checks itself

- If Little Snitch's log, macOS's connection list, the sensor log, Santa or Micro Snitch stops reporting, you get an urgent alert and the page says "Watching, but not everything". It closes by itself when the source is back.
- The checks of startup items, permissions, remote sessions and Wi-Fi run one by one, so one that fails does not stop the others. If they keep failing for 5 minutes, that is an urgent alert too.
- Time in which Mac Watcher was not running is written in the log.
- When it starts it first adds what Little Snitch logged in the last hours without it, such as the first minute after login. It also opens Micro Snitch once, which does not open at login by itself.
- While Little Snitch is silent, macOS's own connection list fills in, including the first minute.
- A program with a familiar name but another place and developer gets its own name, such as "Slack (Downloads)".
- A startup item that runs a script is judged by the script, not by the shell that runs it.
- "Expected" on a change (firewall off, new permission, new startup item, a camera or microphone nobody explained) covers that one time. On a remote visitor it covers 12 hours, and one of your own Tailscale devices for good. On a connection it covers that app and address for good.
- Updates reach your iPhone and iPad by themselves. Only the icon, name and launch picture need the app to be added to the Home Screen again.

## New doors, extensions and Wi-Fi

- **New open door:** you are told when a program starts to accept connections from other devices. Urgent when no known developer signed it. For Python, Node and shells every port counts by itself.
- **Browser extensions:** you are told when one can do more than before (Chrome, Arc, Brave, Edge, Comet, Atlas, Firefox). Safari does not record this.
- **Wi-Fi:** you are told at once when you join a network that is open or uses outdated protection, and urgently when a network you know is suddenly less protected. macOS hides network names, so a network is known by its router. A copy of your network with another router looks like a new network.

## Updates and security holes
The Updates tab shows what is out of date on this Mac and which of it has known security holes: apps, Homebrew, Python environments, global Node tools, and the lock files of projects on your own GitHub accounts.

- New versions are looked up every day, holes every week. Nothing is installed until you press Update. Only your own projects never get a button, because an update can break code.
- You get an alert only for a hole that is used in real attacks (CISA's list) and has a fix, and at once for a package that is malware itself. The rest is a sorted list.
- A version that is less than three days old waits, in case it was tampered with. A fix for a hole under attack does not wait.
- The buttons for many at once only take updates in which nothing moves to a new main version, including everything that shares a library with them. Every other row says what else it would move.
- After a Homebrew update it checks that every Homebrew tool still finds its libraries, and gives commands like `python3` back to the version you had.
- If a Python update breaks another package, the old version is put back. Apps from Homebrew are updated in a Terminal window, because some ask for your password. Other apps update themselves; nothing is replaced for you.
- Python, Node and projects need [OSV-Scanner](https://github.com/google/osv-scanner): `brew install osv-scanner`. It sends names and versions of public packages to osv.dev, nothing else. Desktop, Documents and Downloads are not searched, because macOS would ask for permission.

## Extra checks
- No Time Machine backup, or none for ten days. Another way of backing up? Mark it as expected.
- An app that sends over 25 MB in a day and three times its busiest day of the last two weeks. Browsers and developer tools are left out, and so is your home network. It needs a week of history first.
- A new program that reads your key presses. A script counts by its file, because Python itself is signed. The list of all of them is under Access. For the first three days only unsigned ones are reported.
- While you were away: what was sent, who connected and what was used, after 30 minutes without a key press or mouse move.
- An app whose developer changes or disappears. Must be seen twice, so an update in progress does not count.
- A router replaced by another device in the middle of a connection.
- A program without a known developer that contacts one place on a timer. On 30 days of history a timer rule for all apps would have flagged 32 normal ones, so signed programs are left out.
- New trusted certificates, profiles, proxies, DNS servers, extensions; macOS protections being switched off.
- A warning on the page when Little Snitch's log, the alert helper or a malware list goes quiet.

## Optional: KnockKnock and Santa
KnockKnock (`brew install --cask knockknock`) scans everything that can start by itself, once a day, with its VirusTotal lookup off. Santa records every program that runs, online or not: `brew fetch --cask santa`, then `sudo ./admin/santa.sh`. It stays in Monitor mode. Only programs without a known developer are passed on, without what was typed after their name. Undo with `sudo ./admin/santa.sh remove`.

Never use `sfltool dumpbtm` here: it makes macOS ask for an administrator.

## Upkeep
- Tests, after `./setup.sh`: `/usr/bin/python3 -W ignore -m unittest tests.test_all`
- The location list renews itself each month (about 92 MB). `./setup.sh` does it by hand
- Rebuild the companion app: `./helper/build.sh`
- `data/` holds your traffic history. It is private to your account and git ignores it. After 90 days everything about where and when is deleted and overwritten. The names of your programs and their developers stay, so that known ones are still known.

## Credits and licence

The code is under the [MIT licence](LICENSE). IP geolocation by [DB-IP](https://db-ip.com), CC BY 4.0. Land outline from Natural Earth. Malware lists: abuse.ch (Feodo Tracker, URLhaus), The Spamhaus Project, C2IntelFeeds. Known security holes: OSV.dev, Homebrew and CISA's Known Exploited Vulnerabilities. They are downloaded by your Mac and are not part of this repository. Little Snitch, Micro Snitch, Santa, KnockKnock and Tailscale belong to their makers, who have nothing to do with this project.
