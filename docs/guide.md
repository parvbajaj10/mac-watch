# Mac Watcher, the guide

How each part works, and how to set up the optional ones. For a first look, start with the [README](../README.md).

[Keys and commands](#keys-and-commands) · [The switch](#the-switch) · [What you see](#what-you-see) · [One app, and the tree](#one-app-and-the-tree) · [First contact](#first-contact) · [Alerts](#alerts) · [Urgent alerts on your iPhone](#urgent-alerts-on-your-iphone) · [Malware lists](#malware-lists) · [Blocking](#blocking) · [Extra checks](#extra-checks) · [New doors, extensions and Wi-Fi](#new-doors-extensions-and-wi-fi) · [Open ports](#open-ports) · [Who opens saved passwords and cookies](#who-opens-saved-passwords-and-cookies) · [What Claude Code did](#what-claude-code-did) · [Data breaches at sites you use](#data-breaches-at-sites-you-use) · [Updates and security holes](#updates-and-security-holes) · [History](#history) · [Explain](#explain) · [On your iPhone and iPad](#on-your-iphone-and-ipad) · [Last view while the Mac sleeps](#last-view-while-the-mac-sleeps) · [Site log for iPhone and iPad](#site-log-for-iphone-and-ipad) · [How amounts are counted](#how-amounts-are-counted) · [How places are worked out](#how-places-are-worked-out) · [Who can open the page](#who-can-open-the-page) · [It checks itself](#it-checks-itself) · [Little Snitch detail](#little-snitch-detail) · [KnockKnock and Santa](#knockknock-and-santa) · [The .env file](#the-env-file) · [Battery](#battery) · [Upkeep](#upkeep)

## Keys and commands

Keys: `f` full screen, `r` replay the day, `t` tree or globe, `b` board, `Esc` one step back. Drag the globe to spin it, or drag the ring of small lights to turn just that. Scroll to zoom, double click to return home. Press the day chart to replay from that moment.

`setup.sh` also builds the small companion app, `Mac Watch.app`. It sends the notifications, finds your city and, once you turn it on under System Settings, Privacy & Security, Full Disk Access, tells you about new app permissions.

    ./mac-watch off             switch everything off, also after a restart
    ./mac-watch on              and on again
    ./mac-watch stop            stop it for now
    ./mac-watch login off       no longer start at login
    ./mac-watch phone off       close the way in for your devices
    ./mac-watch phone https     an app for them that also opens without this Mac
    ./mac-watch test-alert      check that notifications reach you

## The switch

The switch at the end of Settings, in the red danger zone, turns everything off and on: on this Mac, and on your iPhone and iPad with Tailscale on. While it is off the same switch is under the globe, with the last view above it.

- Off means that nothing of Mac Watcher runs: no recording, no alerts, no messages, also after a restart. The Mac has to be awake to hear the switch.
- macOS keeps the page's address meanwhile. It starts a small program only when somebody opens the page, which can show the last view and turn everything on. It leaves again after 20 seconds.
- Nothing from that time is taken in afterwards, also not from other logs such as Little Snitch, Santa, NextDNS or Claude Code. The log says when it was off.
- Little Snitch, Santa and Tailscale are programs of their own and go on. If you set up the admin helpers before this switch existed, run `sudo ./admin/update.sh` once, so that they pause too.

## What you see

- **Green** streaks are allowed traffic, **white** is an app's first contact with a company, **amber** belongs to an open alert, **red** is blocked or known malware.
- A streak leaving home is data sent. A dimmer one arriving is data received.
- Every app that was active in the last 15 minutes has a light. The five busiest have their own orbit, the others share one ring. When it gets crowded some names hide; point at a light to read it. Red apps always keep their name.
- An app's light turns red when something it tried was blocked, or when it contacted a known malware site, in the last 15 minutes. It clears by itself.
- The colours under the day chart are filters. Click one or more to show only those on the globe and in the activity list. The × or `Esc` shows everything again.
- A beam from an app to home is traffic served from near you. Its exact server location is not known, so no landing point is invented.
- An app with an open alert has an amber light, with everything between it and your Mac. Out in the world only the streaks to the site the alert is about are amber, and that place keeps an amber dot. The tree shows the same. It ends when you have dealt with the card.
- Where a signal lands, the shield around the globe lights up in its colour. A blocked try is always shown in red. If the site answers from near you or has no known place, the shield lights up around home.
- The arrow next to a title goes back one page at a time, to the place you came from, and in the end to the globe.
- A country turns red if a blocked or malware address there was contacted in the last 30 minutes.

## One app, and the tree

Click an app on the globe or under Busiest apps to see only that app: what it sent, where to, who made it and what it may do. The button next to replay (or `t`) turns the globe into a tree: this Mac, its apps, the programs they run and the sites those contact. Scroll to reach all of today's apps: blocked ones come first, then those with an open alert, then the busiest. Thicker is more data, white is new today, red is on a malware list, faint is quiet for half an hour, and sparks are traffic happening right now. Point at a site for when it was first seen, how many other apps use it and its address. Click it to open it in Details.

Details is the page of one app: every site down to host names, addresses and owners for today, 7 or 30 days, its permissions, startup items and a timeline. On this Mac it can show the app in Finder, open the right settings page and, only while there is an urgent finding, quit it. Nothing is looked up outside for any of this. Small rings on a branch are the programs in between, like a shell or npm: point at the program to read them. They are seen while a program runs, so one that lives for less than about two seconds may be missing. Press the day chart to replay from that moment.

## First contact

For the first 24 hours it learns and stays quiet. After that it flags a new app going online, and a known app contacting a new company or country.
Browsers and developer tools are skipped, because they contact whatever you ask them to. Malware is flagged from the first second, in every app.

## Alerts

Known malware, remote connections and unsigned programs that set themselves to start by themselves notify you at once. Everything else is bundled, at most every 4 hours.
Each finding on the board says what to do. "Expected" keeps it quiet from now on. "Hide" puts it away until it happens again.
Background services that come with one app share one card. If you have had that developer on this Mac for over a week, they only get a line in the log, unless the service is started in an unusual way. Unsigned ones always get an urgent card of their own.
Apple's own programs inside the iOS Simulator share one card, because a test starts dozens of them at once. Your own apps in a simulator, and any malware site, still get their own.
An alert counts as delivered only when the companion app has received it.

## Urgent alerts on your iPhone

Make a Telegram bot with @BotFather and put its token into `.env` as `TELEGRAM_BOT_TOKEN=`. Then open Settings on the iPhone, switch on Telegram alerts, press Open Telegram and then Start. Switching it off is a pause, so you connect only once. The link carries a code that works for half an hour, so only that chat ever gets anything. A message says how many urgent findings there are, never which app or site. It works while this Mac is awake, and you get a card when messages stop arriving.

## Malware lists

Shown red: Feodo Tracker, Spamhaus DROP, URLhaus and, with a key, ThreatFox sites. For review only: C2IntelFeeds and ThreatFox addresses. All are compared on this Mac.

URLhaus and ThreatFox sites list host names, so they only work once the Little Snitch helper is installed. Mac Watcher flags; a firewall [blocks](#blocking).

ThreatFox needs a free key from [abuse.ch](https://auth.abuse.ch), in `.env` as `THREATFOX_KEY=`. Only entries marked 100% certain are used.

DROP list (c) The Spamhaus Project.

## Blocking

Mac Watcher does not block. A firewall can, with the same lists. Settings shows the steps and the addresses to copy, for the one you have.

- **LuLu**, free: open its settings, choose Lists, tick Block List and paste the address from Mac Watcher's Settings. LuLu takes one list, without address ranges, so this is URLhaus in a plain format: sites and addresses that spread malware right now. It loads the list again every day. LuLu asks about every new connection; to only use the list, turn on Passive Mode and choose to allow.
- **Little Snitch**, paid: in the sidebar choose Add Blocklists, then Enter Blocklist URL, and paste each address. It takes several lists, with ranges, and keeps them updated. In the Spamhaus list, turn off the entry "domain www.spamhaus.org". Little Snitch takes the list's own address for a bad site, and then the list can no longer be updated. Do not add FireHOL from the built-in choice: it also blocks home networks and Tailscale.

Site names in Mac Watcher come from Little Snitch. LuLu keeps no log that other apps can read.

**What was blocked** is listed on the board under Access: each app and site of the last 30 days, how often, and since when it can be reached again. This needs Little Snitch. For macOS's own firewall you see which apps it blocks, because macOS does not record single refused tries.

To let one app through a block, add a rule in Little Snitch: press +, choose the app, set Action to Allow, Direction to Outgoing and To to Hostnames, and type the site. Everything else stays blocked. If the app has a Deny rule of its own for that site, untick that one. Still blocked? Search for the site in Little Snitch and untick the entry with the red cross. Mac Watcher has no button for this, because Little Snitch takes no rules from other programs. Leave a site blocked if it is on a malware list or you do not know it.

## Extra checks

- Review only shows what needs you. An app from Apple, the App Store, Homebrew or a developer you already have that contacts something new gets a line in the activity log, not a card. Known malware always alerts.
- Several signs from one app within a day (new, starts by itself, new permission, open to other devices and so on) become one card. It is urgent when no known developer signed the app.
- Ways into this Mac: a new SSH key or a new file that hands out admin rights is urgent. Changes to the SSH settings, the hosts file or the sudo password check get a card, and changes made by a macOS update only a line. Only fingerprints of keys are kept.
- No Time Machine backup, or none for ten days. Another way of backing up? Mark it as expected.
- An app that sends over 25 MB in a day and three times its busiest day of the last two weeks. Browsers and developer tools are left out, and so is your home network. It needs a week of history first.
- A new program that reads your key presses. A script counts by its file, because Python itself is signed. The list of all of them is under Access. For the first three days only unsigned ones are reported.
- While you were away: what was sent, who connected and what was used, after 30 minutes without a key press or mouse move.
- An app whose developer changes or disappears. Must be seen twice, so an update in progress does not count.
- A router replaced by another device in the middle of a connection.
- A program that looks for 20 or more sites that do not exist within an hour. Some malware tries made-up names until its owner answers. macOS notes these lookups with the program but hides the names, so only the number is shown. Browsers are left out, and so are hours in which several programs fail at once, because that is the network. Over 17 hours and 20,000 lookups on a busy Mac no normal program went above 5. A program that does its own lookups is not seen.
- A program without a known developer that contacts one place on a timer. On 30 days of history a timer rule for all apps would have flagged 32 normal ones, so signed programs are left out.
- New trusted certificates, profiles, proxies, DNS servers, extensions; macOS protections being switched off.
- A warning on the page when Little Snitch's log, the alert helper or a malware list goes quiet.

## New doors, extensions and Wi-Fi

- **New open door:** you are told when a program starts to accept connections from other devices. Urgent when no known developer signed it. For Python, Node and shells every port counts by itself.
- **Browser extensions:** you are told when one can do more than before (Chrome, Arc, Brave, Edge, Comet, Atlas, Firefox). Safari does not record this.
- **Wi-Fi:** you are told at once when you join a network that is open or uses outdated protection, and urgently when a network you know is suddenly less protected. macOS hides network names, so a network is known by its router. A copy of your network with another router looks like a new network.

## Open ports

Access lists every open TCP port, read from macOS when you open it and again every five seconds while you look. Nothing about them is stored.

- **What it is:** the program, its project folder, and what started it. If that was Claude Code, you see which session.
- **Who can reach it:** your network, only your own devices through Tailscale, or only this Mac.
- **Who is connected now:** a program on this Mac, or the address of another device.
- **Stop:** for servers of yours that run in a project folder or that Claude Code started, such as Node or Python. It takes a second click, asks the program to end, and works only on this Mac's own page, not on your iPhone or iPad.

A program that opens a new port to other devices still gives you a card. Ports only this Mac can reach never do. UDP is not listed.

## Who opens saved passwords and cookies

Optional, with Santa: `sudo ./admin/secrets.sh`, then install the profile that opens. Santa then writes down which programs open the files where browsers keep passwords and cookies. It never blocks and never reads what is in them. A program without a known developer, or a command like `cp` or `python`, is urgent. A known app gets one calm card the first time. Undo with `sudo ./admin/secrets.sh remove`.

Playwright's test browsers open their own Keychain entry and carry no developer's signature. They get one calm card when they run from Playwright's own folder and Claude or a terminal started them. Anything else stays urgent.

## What Claude Code did

Claude Code keeps a record of every session in `~/.claude`. Mac Watcher reads it and lists only what deserves a look, with the exact command. Everything else is counted, not listed.

| Flag | For example |
|---|---|
| Secrets | SSH and cloud keys, `.env` files, saved sign-ins, passwords from the Keychain |
| Key in the chat | Keys and tokens, a password, card, Aadhaar and PAN numbers |
| Hard to undo | A forced push, code made public, a script run straight from the internet, a macOS protection switched off |
| Protected place | Administrator rights, shell profiles, startup items, macOS settings |
| Deleted | Folders outside the project that the session did not make itself, `git reset --hard` |
| Left this Mac | Uploads, published packages and releases, tunnels |
| Stopped | What auto mode, your rules or you refused |

It is the first line in Review. "Fine" hides that exact thing for good, with an Undo. Flags never alert your iPhone.

- Nothing is installed into Claude Code and nothing is changed there. Kept here is when a command ran, where it stands in the record, and what was flagged about it. The words are read from Claude's own file when you open the page.
- Of a key that was found only its last three characters are kept. On the page keys are hidden where they can be recognised.
- Connections are linked to a session by the process itself ("seen by this Mac") or by the time ("probably"). A card in Review names the session behind it in the same way.
- It reads commands, not what a script does inside. It sees Claude Code on this Mac, not sessions in the cloud. An agent could change its own record, but not what this Mac saw.
- The rules are in `macwatch/flags.py`. When they change, older sessions are read again.

## Data breaches at sites you use

Once a day the public list of [Have I Been Pwned](https://haveibeenpwned.com) is fetched, without a key, and compared on this Mac with the sites your apps, phone and iPad contacted. You get a card when one of them had a breach that became known in the last year, urgent when passwords leaked and it is new. Nothing about you is sent. It cannot know whether you have an account there, or whether your own data is in it: for that, use their free [email alerts](https://haveibeenpwned.com/NotifyMe). Sites they mark as sensitive are only named under Details. The list is by Have I Been Pwned, CC BY 4.0.

## Updates and security holes

The Updates tab shows what is out of date on this Mac and which of it has known security holes: apps, Homebrew, Python environments, global Node tools, and the lock files of projects on your own GitHub accounts.

- New versions are looked up every day, holes every week. Nothing is installed until you press Update. Only your own projects never get a button, because an update can break code.
- You get an alert only for a hole that is used in real attacks (CISA's list) and has a fix, and at once for a package that is malware itself. The rest is a sorted list.
- A version that is less than three days old waits, in case it was tampered with. A fix for a hole under attack does not wait.
- The buttons for many at once only take updates in which nothing moves to a new main version, including everything that shares a library with them. Every other row says what else it would move.
- After a Homebrew update it checks that every Homebrew tool still finds its libraries, and gives commands like `python3` back to the version you had.
- If a Python update breaks another package, the old version is put back. Apps from Homebrew are updated in a Terminal window, because some ask for your password. Other apps update themselves; nothing is replaced for you.
- Python, Node and projects need [OSV-Scanner](https://github.com/google/osv-scanner): `brew install osv-scanner`. It sends names and versions of public packages to osv.dev, nothing else. Desktop, Documents and Downloads are not searched, because macOS would ask for permission.

## History

Every day that is still kept, with its busiest apps, places, findings, camera and microphone use, and log. "Replay this day" plays it on the globe. The top shows your last 7 days in a few lines: what is new, what sent the most, what was flagged. Search finds which app contacted a site or company, on this Mac and on your devices. The answers never leave this Mac.

## Explain

Every company under Apps, and most findings, have an Explain button. It first shows what this Mac knows. "Ask Claude" then sends exactly the text shown, through Claude Code and your own Claude plan, with no tools and no access to files. Claude Code adds your account email, macOS version and the date. Websites opened in a browser, your account name and what was typed after a program's name are never included. Answers are saved here, so the same question is not sent twice.

## On your iPhone and iPad

`mac-watch phone on`, then open the address it prints in Safari with Tailscale on, Share, Add to Home Screen. Layouts are made for large iPhones and 11-inch iPads, both ways up. An iPhone turned on its side shows a lighter version of the iPad view, with the lists, the day chart and the tree. It is plain http by default: Tailscale already encrypts it, and an https certificate puts this Mac's name in a public register. With plain http the Mac has to be awake and mac-watch running, because iOS loads the page from the Mac each time. Notifications appear on the Mac; [urgent ones can also reach the iPhone](#urgent-alerts-on-your-iphone).

**An app that also opens without the Mac.** With https, iOS lets the app keep a copy of itself. It then always opens in full screen, also with the Mac asleep, with Tailscale off or without internet. It shows the data from the last time you had it open, says why it is not live, and goes live by itself. It starts from that copy, so the globe turns at once, grey and without names. With the first data it swings to where your Mac is, and the grey lights become your devices and apps. After an update it fetches the new files by itself.

1. On Tailscale's [Machines page](https://login.tailscale.com/admin/machines), open the three dots next to this Mac, choose Edit machine name, untick Auto-generate from OS hostname and give it a neutral name such as `mac`. Do this first: the next step makes the name public for good. Icons and other programs that use the old name stop working.
2. On the [DNS page](https://login.tailscale.com/admin/dns), under HTTPS Certificates, choose Enable HTTPS.
3. Run `./mac-watch phone https`. It prints the new address. It still opens only on your own Tailscale devices.
4. Do your iPhone or iPad use NextDNS? Then it may answer the name instead of Tailscale, and Safari says that the server cannot be found. In NextDNS, under Settings, Rewrites, add the new address, without `https://`, with this Mac's Tailscale IP address as the answer. The app then says "Mac not reachable" instead of "Tailscale off", because the name is always known.
5. Open the address in Safari, Share, Add to Home Screen. Open the new icon once and leave it open for ten seconds, so that it can keep its copy. Delete the old icon.

The copy holds the same data as the [last view](#last-view-while-the-mac-sleeps): no flagged commands, settings or keys, and your home rounded to about 10 km. It is renewed at most every ten minutes while you look. Tailscale renews the certificate by itself; if it does not, you get a card ten days before it runs out. `./mac-watch phone on` goes back to plain http.

Each of your Tailscale devices is a light on the outer ring. Grey and still means not connected. Tap one to see its own view.

**Each device in its own place.** With the https app, tap the device's own name once on that iPhone or iPad and allow the location. From then on it measures its place each time you open the app, and the home dot moves there when you look at that device. A page cannot do this in the background, so an older place is shown with its time. iOS asks again now and then. If you say no, it stops until you tap the name again. Your Mac keeps only the city, the position to about 1 km and the time, for at most a month. Details, Location, Forget removes it. The last view in iCloud holds it to about 10 km.

**Live iPhone and iPad view.** Once per device: connect it by cable, tap Trust, and in Finder turn on "Show this iPhone when on Wi-Fi". Nothing is installed on it.
- By cable: apps, places and amounts, from iOS's own packet recorder. Only headers are read; content is never kept.
- On the same Wi-Fi: apps and amounts, from the data-use lines of the device's log. iOS refuses the recorder without a cable, so places are the ones last seen by cable.
- Away from home, optional: let the device use this Mac as its Tailscale exit node while you watch. You then see sites, places and amounts on any network. App names are guesses from what the cable showed and are marked "probably". The more you use it by cable with this view open, on either device, the more names it knows; the rest say "App not known". The steps are under Details, "Watch it away from home". Set Exit Node back to None afterwards: if the Mac sleeps, the device has no internet until you do.

- It records only while that view is open, and stops 30 seconds after.
- Optional: Details can add the last 7 days from Apple's App Privacy Report, a file you export by hand.
- Optional: a site log that works day and night, away from home too, without a cable. See [Site log](#site-log-for-iphone-and-ipad).

## Last view while the Mac sleeps

When the lid is closed or Tailscale is off, the live page cannot open. Switch this on under Settings, and Mac Watcher saves this same page with its last data to your own iCloud Drive, every ten minutes while the Mac is awake and at once after it wakes up. It is one file of about half a megabyte, always the same: `Mac Watcher/Last view.txt` in the Shortcuts folder.

On your iPhone or iPad, once:

1. In Shortcuts, make a new shortcut and add Get File from Folder. Choose the Shortcuts folder and type the path `Mac Watcher/Last view.txt`.
2. Below it add Get Text from Input, then Open URLs.
3. Name it exactly `Mac Watcher`, and add it to the Home Screen. Allow it to open web content when iOS asks.

Use this icon as your way in. If the Mac answers, it goes on to the live page within a second. If not, you see the last view, and the corner says why:

| Corner | Colour | Meaning |
|---|---|---|
| Live | green | the live page |
| Mac not reachable | amber | asleep, switched off, or Tailscale is off |
| Tailscale off | amber | turn it on, and the page goes live by itself |
| No internet | amber | this device is offline |
| Mac Watcher stopped | red | the Mac is on, but Mac Watcher is not running |
| Switched off | grey | you turned it off. The switch is right there |

Green is only for what is live right now. A live page that loses the Mac says the same. The shortcut opens Safari. For full screen, use the [app that also opens without the Mac](#on-your-iphone-and-ipad). This save is often newer than the app's own copy, because it does not need the app to be open.

- Safari shows the globe with the last minutes of traffic, the replay of the day, Review, Apps, History, Access and Updates. It says when it was saved. Nothing can be changed there. The shortcut does not work on a Mac.
- Left out: flagged commands, settings, and every value in `.env`. Home is rounded to about 10 km. The page may ask one address, this Mac's name inside your own Tailscale network, and only whether it answers. Everything else is refused.
- Apple holds the keys to iCloud Drive files, unless you turned on Advanced Data Protection.
- If iCloud has not taken a new one for three hours while the Mac was awake and online, the page tells you. Switching it off deletes the file.

## Site log for iPhone and iPad

Optional. Shows which sites your iPhone and iPad looked up, on Wi-Fi and on mobile data, also for the hours when this Mac was off. No app to install, no Apple developer fee, and nothing passes through this Mac.

It uses [NextDNS](https://nextdns.io), a DNS service with a free plan. NextDNS writes down each lookup, Mac Watcher collects the list and checks it against the malware lists. You see sites and times only: no amounts, and app names are guesses. NextDNS sees the names of the sites those devices visit, so decide whether you are fine with that.

1. Make a NextDNS account. Under Settings, choose how long it keeps logs and turn on Cache Boost and CNAME Flattening, which save lookups. To only watch, turn off the blocklists under Security and Privacy.
2. Create a file `.env` in this folder with `NEXTDNS_PROFILE=` and your profile's ID, and `NEXTDNS_API_KEY=` and the key from your NextDNS account page, each on its own line. Then run `chmod 600 .env`. Git ignores the file. You can leave the key out and keep it in the Keychain instead: `security add-generic-password -U -s mac-watch-nextdns -a nextdns -w`.
3. Make one profile per device at [apple.nextdns.io](https://apple.nextdns.io) and install it on that device. The device name must contain `iPhone` or `iPad`. Under More options, exclude Apple's own sites: `apple.com, icloud.com, aaplimg.com, apple-dns.net, mzstatic.com, cdn-apple.com, icloud-content.com, apple-cloudkit.com, apple.news`. In a short test they were about a third of all lookups and say little.
4. If you open Mac Watcher on the phone through Tailscale, add a rewrite in NextDNS under Settings: your Mac's full Tailscale name, pointing to its Tailscale address. Without it the phone asks NextDNS for that name and the page no longer opens.

The free plan covers 300,000 lookups a month. Details shows how many you used. Past the limit only the log pauses; the internet on your devices keeps working.

It warns when it goes quiet, and closes the warning when it works again: free lookups running out or used up, key refused, profile or `.env` gone, NextDNS not readable for an hour, logging switched off there, a device silent for long (phone 12 hours, iPad 3 days, while online), a device with an unknown name, this Mac's address missing at NextDNS, and days that were already deleted.

## How amounts are counted

With Little Snitch, every number comes from its log, line by line. Without it, or while it is silent, macOS's own connection list fills in. The two never count the same moment. After a restart, counting goes on at the last line that was counted.

Many sites can share one address. With Little Snitch, amounts and blocks are filed under the site that was really asked for. Traffic without a name gets one only if that app uses a single site at that address; otherwise you see the owner of the address. Private Relay traffic counts, but its hidden addresses are not part of the number of addresses.

Sizes are the way Finder shows them: 1 MB is 1,000,000 bytes. A day runs from midnight to midnight where you are, also when the clocks change.

## How places are worked out

1. The address is looked up in an offline copy of DB-IP Lite.
2. The reply time is checked against the speed of light in fibre. If a "San Francisco" server answers in 13 ms, it is not in San Francisco, and it is shown as near you.
3. An address nobody timed, such as a blocked one, is shown near you if the same site of the same owner was already proven to answer from near you.
4. Home comes from macOS Location Services through `Mac Watch.app`, rounded to about 1 km. The same app reads which apps you allowed to use the camera, files and so on, so it needs Full Disk Access. After rebuilding it, switch that off and on again.

IP locations are estimates: usually right for the country, less so for the city.

## Who can open the page

Your own browsers on this Mac just open the page. Other programs, other accounts and websites are refused. A browser that is not recognised gets in once you type `mac-watch`. Your iPhone and iPad come in through Tailscale and notice nothing. The key is in `data/key`; delete it and restart to lock everyone out.

## It checks itself

- If Little Snitch's log, macOS's connection list, the sensor log, Santa or Micro Snitch stops reporting, you get an urgent alert and the page says "Watching, but not everything". It closes by itself when the source is back.
- The checks of startup items, permissions, remote sessions and Wi-Fi run one by one, so one that fails does not stop the others. If they keep failing for 5 minutes, that is an urgent alert too.
- If Santa's link runs but nothing arrives for 3 hours of use, or three times the longest pause seen so far, you are told.
- If Tailscale's record of your iPhone's traffic cannot be read, the view falls back to the same Wi-Fi and the page says so.
- A month before Tailscale signs out one of your devices you get a card, because after that the page would just stop opening there.
- If Claude Code is in use but nothing could be read from its record for four days, the page says so.
- Time in which Mac Watcher was not running is written in the log.
- When it starts it first adds what Little Snitch logged while it was not running, such as the first minute after login. It also opens Micro Snitch once, which does not open at login by itself.
- While Little Snitch is silent, macOS's own connection list fills in, including the first minute.
- A program with a familiar name but another place and developer gets its own name, such as "Slack (Downloads)".
- A startup item that runs a script is judged by the script, not by the shell that runs it.
- "Expected" on a change (firewall off, new permission, new startup item, a camera or microphone nobody explained) covers that one time. On a remote visitor it covers 12 hours, and one of your own Tailscale devices for good. On a connection it covers that app and address for good.
- Updates reach your iPhone and iPad by themselves. Only the icon, name and launch picture need the app to be added to the Home Screen again.

## Little Snitch detail

Adds host names, blocked connections and up to 30 days of history. Read `admin/install.sh` first, it is short.

    sudo ./admin/install.sh
    sudo ./admin/uninstall.sh

After a change to the two helpers: `sudo ./admin/update.sh`. It also deletes the history file that was already imported. The helper checks Little Snitch's signature before every start.

## KnockKnock and Santa

KnockKnock (`brew install --cask knockknock`) scans everything that can start by itself, once a day, with its VirusTotal lookup off. Open KnockKnock once after installing it: until then macOS may hold it back. Santa records every program that runs, online or not: `brew fetch --cask santa`, then `sudo ./admin/santa.sh`. It stays in Monitor mode. Only programs without a known developer are passed on, without what was typed after their name. Undo with `sudo ./admin/santa.sh remove`.

Never use `sfltool dumpbtm` here: it makes macOS ask for an administrator.

## The .env file

Everything in it is optional. Create a file `.env` in this folder, one line each, and run `chmod 600 .env`. Git ignores it.

| Line | For |
|---|---|
| `NEXTDNS_PROFILE=` and `NEXTDNS_API_KEY=` | [Site log for iPhone and iPad](#site-log-for-iphone-and-ipad) |
| `TELEGRAM_BOT_TOKEN=` | [Urgent alerts on your iPhone](#urgent-alerts-on-your-iphone) |
| `THREATFOX_KEY=` | [More malware sites](#malware-lists) |

## Battery

In the background Mac Watcher uses about 2 to 4 percent of one processor core on an M1 Pro, with its helpers about 5. An open page costs more, because the globe is drawn all the time: about 40 percent of a core while you use it, 30 after 20 seconds without a touch, 20 for the tree and 4 for the board. A page in the background costs next to nothing. On an iPhone or iPad nothing of Mac Watcher runs while its page is closed.

## Upkeep

- Tests, after `./setup.sh`: `/usr/bin/python3 -W ignore -m unittest tests.test_all`
- The location list renews itself each month (about 92 MB). `./setup.sh` does it by hand
- Rebuild the companion app: `./helper/build.sh`
- `data/` holds your traffic history. It is private to your account and git ignores it. After 90 days everything about where and when is deleted. The daily copies keep it for a few days more, and an SSD may hold on to deleted data for a while, which is why FileVault should be on. The names of your programs and their developers stay, so that known ones are still known.
- One copy of the records a day, the last three are kept in `data/copies`. If the records are damaged at start, the newest good copy is used and you are told
