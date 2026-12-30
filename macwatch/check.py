"""Watches the watcher: is every source still reporting? A quiet page must never look like a safe one."""
import os, subprocess, sys, threading, time
from .geo import ROOT

HELPER = os.path.join(ROOT, "Mac Watch.app")
MISSED = 300_000        # bytes nettop must have seen before silence from Little Snitch counts as missing something
NAMES = {"snitch": "Little Snitch's log", "nettop": "macOS's own connection list", "sensors": "The camera, microphone and screen log", "santa": "The Santa link", "micro": "Micro Snitch",
         "access": "The checks of permissions, startup items and protections", "location": "The location reader", "upkeep": "The malware list updates", "knock": "The KnockKnock scan", "updates": "The update check", "places": "The check of backups and locations", "lookups": "The site log collector", "seek": "The count of lookups for sites that do not exist", "breaches": "The breach watch", "reach": "The link to your iPhone", "agents": "The agent recorder", "lastview": "The last view for your iPhone"}
LOST = {"lastview": "The page your iPhone opens while this Mac sleeps is not being updated", "agents": "What Claude Code does is not linked to its sessions", "seek": "A program that tries many made-up sites goes unseen", "breaches": "Breaches at sites you use go unseen", "lookups": "The sites your phone and iPad look up are not being collected", "snitch": "Blocked connections, incoming connections and site names are missing. macOS's own list covers the rest until it is back",
        "nettop": "Timing, and the stand-in for Little Snitch, are missing", "sensors": "Camera, microphone and screen use is not being recorded",
        "santa": "Programs without a known developer are not being recorded", "micro": "A camera or microphone switching on without a named app goes unseen"}
PROCESS = {"snitch": "littlesnitch log-traffic --stream", "santa": "/mac-watch-santa.sh", "micro": "/Micro Snitch.app/Contents/MacOS/Micro Snitch"}


def running():
    """{source: is its program running}, or {} when that could not be read."""
    try: r = subprocess.run(["/bin/ps", "-axo", "args="], capture_output=True, text=True, errors="replace", timeout=15)
    except (OSError, subprocess.TimeoutExpired): return {}
    return {k: any(p in line for line in r.stdout.splitlines()) for k, p in PROCESS.items()} if r.returncode == 0 and r.stdout else {}


class Check:
    """Times come from a clock that stands still while the Mac sleeps, so waking up is not mistaken for silence."""
    def __init__(self, engine, clock=time.monotonic):
        self.e, self.clock = engine, clock
        self.opened = 0
        self.began, self.heard, self.broken, self.down, self.missed, self.now = clock(), {}, {}, set(), 0, {}

    def beat(self, source):
        self.heard[source] = self.clock()
        if source == "snitch": self.missed = 0

    def santa(self):
        """Santa recorded something. The longest pause so far shows what is normal on this Mac."""
        gap = int(self.quiet("santa")); self.beat("santa")
        if gap > (self.e.s.get("santa_gap") or 0) + 60: self.e.s.set("santa_gap", gap)

    def mute(self):
        """Its link runs, yet nothing arrives: Santa may write its record differently since an update. Needs two days of records to know what is normal."""
        first = self.e.s.q("SELECT MIN(first) t FROM programs")[0]["t"]
        return bool(first) and self.e.now() - first > 2 * 86400 and self.quiet("santa") > max(3 * 3600, 3 * (self.e.s.get("santa_gap") or 0))

    def quiet(self, source):
        return self.clock() - self.heard.get(source, self.began)

    def look(self, found=None):
        s, bad = self.e.s, {}; found = dict(running() if found is None else found)
        # Offline there is nothing to report, so silence alone proves nothing.
        gone = found.pop("snitch", None) is False
        if s.get("snitch_seen") and self.quiet("snitch") > 180 and (gone or self.missed > MISSED // 10): bad["snitch"] = "has stopped"
        elif self.missed > MISSED and self.quiet("rows") > 180 and s.get("snitch_seen"): bad["snitch"] = "is running but reports no traffic"
        if self.quiet("nettop") > 120: bad["nettop"] = "has stopped"
        if self.quiet("access") > (300 if "access" in self.heard else 900): bad["access"] = "keep failing"       # the first round checks many signatures and may be slow
        seen = set(s.get("sources") or [])
        for k, on in found.items():
            if on and k not in seen: seen.add(k); s.set("sources", sorted(seen))
            if k in seen and not on: bad[k] = "is not running"
            elif k == "santa" and on and self.mute(): bad[k] = "is running but has recorded nothing for hours"
        for name, (n, at) in list(self.broken.items()):
            if self.clock() - at > 180: del self.broken[name]
            elif n >= 3: bad.setdefault(name, "keeps failing")
        for k in set(bad) & self.down - set(self.now):                 # true on two looks in a row, so a restart is not an alarm
            self.e.alert("blind", "danger", "Mac Watcher", NAMES.get(k, k), f"{NAMES.get(k, k)} {bad[k]}. {LOST.get(k, 'Part of what happens on this Mac goes unseen')}")
            self.now[k] = bad[k]
        for k in set(self.now) - set(bad):
            del self.now[k]; self.e.over("blind", "Mac Watcher", NAMES.get(k, k), f"{NAMES.get(k, k)} {'are' if NAMES.get(k, k).startswith(('The checks', 'The malware')) else 'is'} back")
        self.down = set(bad)

    def lines(self):
        return [f"{NAMES.get(k, k)} {v}. {LOST.get(k, '')}".strip() for k, v in self.now.items()]

    def keep(self, name, fn, stop):
        """Runs a source for as long as Mac Watcher runs. One bad line must not end it for good."""
        while not stop.is_set():
            try: fn()
            except Exception as x: print(f"{name}: {type(x).__name__}: {x}", file=sys.stderr, flush=True)
            if stop.is_set(): return
            n, at = self.broken.get(name, (0, 0)); now = self.clock()
            self.broken[name] = (n + 1 if now - at < 120 else 1, now)
            stop.wait(5)

    def run(self, stop):
        # Anything still marked as down from last time starts fresh: the first looks decide.
        for f in self.e.s.q("SELECT value FROM findings WHERE kind='blind' AND status='open'"): self.e.over("blind", "Mac Watcher", f["value"], "")
        self.gap()
        if not stop.wait(15): self.micro()
        while not stop.wait(30): self.look(); self.helper(); self.e.s.set("alive", int(time.time()))

    def micro(self, app="/Applications/Micro Snitch.app", start=lambda app: subprocess.run(["/usr/bin/open", "-g", app], capture_output=True, timeout=20)):
        """Micro Snitch does not open at login by itself. Once per start only, so it stays closed if you quit it."""
        if os.path.isdir(app) and subprocess.run(["/usr/bin/pgrep", "-f", os.path.join(app, "Contents/MacOS/")], capture_output=True).returncode == 1: start(app)

    def helper(self, start=lambda: subprocess.run(["/usr/bin/open", "-g", HELPER], capture_output=True, timeout=20)):
        """The companion app closes when macOS changes its permissions. It asks for alerts every 4 seconds, so half a minute of silence means it is gone."""
        if self.clock() - max(self.opened, self.began) < 60 or time.time() - getattr(self.e, "alerts_at", 0) < 30 or not os.path.isdir(HELPER): return
        self.opened = self.clock(); start()

    def gap(self, now=None):
        """Hours without Mac Watcher must not look like hours in which nothing happened."""
        now, last = now or time.time(), self.e.s.get("alive")
        if last and now - last > 600:
            t = lambda x: time.strftime("%H:%M" if time.localtime(x)[:3] == time.localtime(now)[:3] else "%-d %b, %H:%M", time.localtime(x))
            self.e.s.event("gap", f"Mac Watcher was not running from {t(last)} to {t(now)}, so " + ("only traffic that Little Snitch logged meanwhile was recorded" if self.e.s.get("snitch_seen") else "nothing was recorded"), int(now))
