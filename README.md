# Mac Watcher

[![License: MIT](https://img.shields.io/badge/license-MIT-green)](LICENSE)

**See where your Mac talks to, live on a globe, and get told when something new or dangerous happens.** It runs on your Mac only: no account, no cloud, no telemetry. Built with Python's standard library, SQLite and a hand-written WebGL2 globe, so there are no packages to install.

![The live globe with a light for every app, only the blocked traffic after a click on red, and the tree of all apps and sites](docs/mac.gif)

## What it does

- **Live globe:** every active app has its own light, and its traffic flies to where it really goes. Replay any day that is still kept.
- **One look, one colour:** green is allowed, white is a first contact, amber needs a look, red is blocked or malware. Click a colour to see only that.
- **Tree:** this Mac, all of today's apps, the programs they run and the sites those contact. Click an app for its own page.
- **Blocked:** [what Little Snitch stopped](docs/guide.md#blocking), for which app and how often, and how to let one app through.
- **First contact:** a new app going online, or a known app contacting a new company or country.
- **Malware:** addresses and sites on public malware lists, compared on your Mac, and programs that keep trying made-up sites.
- **Changes on your Mac:** startup items, permissions, open ports, SSH keys, browser extensions, Wi-Fi security, and who uses the camera, microphone or screen.
- **Open ports:** [every one of them](docs/guide.md#open-ports), with its program and project folder, what started it, who can reach it and who is connected now.
- **Security holes:** out of date apps and packages, with buttons to update them.
- **Data breaches:** at sites your apps contacted.
- **What Claude Code did:** [only what deserves a look](docs/guide.md#what-claude-code-did), with the exact command: secrets it opened, what it deleted, what left your Mac.
- **Your iPhone and iPad:** the same page on both, and their own traffic too. The app [also opens without the Mac](docs/guide.md#on-your-iphone-and-ipad), with its last data and the reason.

One switch turns everything [off and on again](docs/guide.md#the-switch), from any of your devices. Every finding says what to do. Most of what is normal stays out of your way: only urgent things alert at once.

<p align="center"><img src="docs/iphone.gif" alt="On an iPhone: the globe, a replay, and what to do about a finding" width="270"></p>

Both recordings show invented data, from `tools/demo.py`.

## Start

You need macOS 13 or newer and Apple's command line tools (`xcode-select --install`). Developed and used on macOS 15.

    git clone https://github.com/parvbajaj10/mac-watch && cd mac-watch
    ./setup.sh                          about 92 MB of offline location data, needs no administrator
    /usr/bin/python3 tools/demo.py      optional: look around with invented data first
    ./mac-watch                         start it and open the page. The window can be closed
    ./mac-watch login on                optional: start at every login
    ./mac-watch phone on                optional: open it on your iPhone and iPad

Or give this repository to Claude Code and ask it to set it up for you: [CLAUDE.md](CLAUDE.md) tells it how, and what to leave to you.

For the first 24 hours it learns what is normal and stays quiet, except about malware.

## What works with what

**You do not need to buy anything.** macOS alone gives you apps, places, amounts, first contacts, malware addresses, permissions, startup items, open ports, Wi-Fi, breaches, and camera, microphone and screen use. Without Little Snitch you see the company behind an address instead of the site name.

Everything below is optional, and free or with a free plan unless a price is given.

| Add | To get |
|---|---|
| [LuLu](https://objective-see.org/products/lulu.html) | [Blocks malware sites](docs/guide.md#blocking), the free way. Mac Watcher itself only tells you |
| [Little Snitch](https://www.obdev.at/products/littlesnitch/), paid | Site names, malware sites, blocked and incoming connections, 30 days of history. It also blocks |
| [Micro Snitch](https://www.obdev.at/products/microsnitch/), paid | A camera or microphone that switches on without a named app |
| [Santa](https://northpole.dev) | Programs without a known developer that ran, and [programs that open saved passwords and cookies](docs/guide.md#who-opens-saved-passwords-and-cookies) |
| [KnockKnock](https://objective-see.org/products/knockknock.html) | Rare kinds of startup items |
| [Homebrew](https://brew.sh) | Outdated tools and apps, and their known security holes |
| [OSV-Scanner](https://github.com/google/osv-scanner) | Known holes in your Python and Node packages |
| [ThreatFox](https://threatfox.abuse.ch) key, free | [More malware sites](docs/guide.md#malware-lists) |
| [Tailscale](https://tailscale.com) | The page on your iPhone and iPad, and [their traffic while you watch](docs/guide.md#on-your-iphone-and-ipad) |
| [NextDNS](https://nextdns.io), free plan | [Sites your iPhone and iPad look up](docs/guide.md#site-log-for-iphone-and-ipad), day and night, away from home too |
| A [Telegram](https://telegram.org) bot of your own | [Urgent alerts on your iPhone](docs/guide.md#urgent-alerts-on-your-iphone) |
| [Claude Code](https://claude.com/claude-code), needs a Claude plan | An "Ask Claude" button that explains a finding. What it did is listed without asking Claude anything |

Little Snitch and Micro Snitch together cost about €63 once (December 2026, see [their shop](https://www.obdev.at/shop/index.html)).

## What leaves your Mac

Your traffic history never does. Mac Watcher downloads public lists: locations, malware, breaches and security holes. The rest happens only if you set it up or press it:

- **OSV-Scanner:** names and versions of your public packages go to osv.dev and pypi.org.
- **Ask Claude:** the text shown to you first, through your own Claude account.
- **Telegram:** the number of urgent findings, never which app or site.
- **Last view:** this page with its last data, in your own iCloud Drive.
- **NextDNS:** the sites your iPhone and iPad look up go through NextDNS, as with any DNS service.

## What it cannot do

It watches and tells; it does not block. It sees who an app talks to, not what is said. IP locations are estimates: usually right for the country, less so for the city. A program with administrator rights can hide from it or switch it off. It is a personal tool and has had no independent security review.

## More

[The guide](docs/guide.md) explains every part and how to set up the optional ones. [SECURITY.md](SECURITY.md) says how to report a problem.

## Credits and licence

The code is under the [MIT licence](LICENSE). IP geolocation by [DB-IP](https://db-ip.com), CC BY 4.0. Land outline from Natural Earth. Malware lists: abuse.ch (Feodo Tracker, URLhaus, ThreatFox), The Spamhaus Project, C2IntelFeeds. Data breaches: [Have I Been Pwned](https://haveibeenpwned.com), CC BY 4.0. Known security holes: OSV.dev, Homebrew and CISA's Known Exploited Vulnerabilities. Your Mac downloads them; they are not part of this repository. The tools named above belong to their makers, who have nothing to do with this project.
