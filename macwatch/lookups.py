"""Which sites your iPhone and iPad looked up, day and night, on Wi-Fi and on mobile data. No cable, no app, and nothing passes through this Mac.
The device asks NextDNS (free, your own account) where each site is. This reads that list and keeps it here, so hours when this Mac was off are not lost.
It shows sites and times only: no amounts, and which app it was is a guess from what the cable or Apple's report showed before."""
import json, os, re, subprocess, threading, time, urllib.error, urllib.parse, urllib.request
from datetime import datetime, timedelta, timezone
from .devices import tailscale
from .geo import ROOT
from .live import UNSURE, Guess
from .phone import app as app_name

FREE, KEPT, LATE = 300_000, 7, 120      # free lookups a month, days NextDNS keeps them, seconds a lookup may arrive late in its list
APPLE = {"apple.com", "icloud.com", "aaplimg.com", "apple-dns.net", "mzstatic.com", "cdn-apple.com", "icloud-content.com", "apple-cloudkit.com", "apple.news", "apple-relay.fastly-edge.com"}
SITE = re.compile(r"[a-z0-9_-]+(\.[a-z0-9_-]+)+")


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a): return None      # the key goes to NextDNS and nowhere else


def config(path=os.path.join(ROOT, ".env")):
    """(profile, key) or None. The key is in .env, or else in the Keychain."""
    try:
        with open(path) as f: v = dict(l.strip().split("=", 1) for l in f if "=" in l and not l.startswith("#"))
    except (OSError, ValueError): return None
    who, key = v.get("NEXTDNS_PROFILE", "").strip(), v.get("NEXTDNS_API_KEY", "").strip()
    if who and not key:
        try: key = subprocess.run(["/usr/bin/security", "find-generic-password", "-s", "mac-watch-nextdns", "-w"], capture_output=True, text=True, timeout=10, stdin=subprocess.DEVNULL).stdout.strip()
        except (OSError, subprocess.TimeoutExpired): pass
    return (who, key) if re.fullmatch(r"[0-9a-f]{4,12}", who) and re.fullmatch(r"[\x21-\x7e]{8,200}", key) else None


def ask(conf, path, **q):
    r = urllib.request.Request(f"https://api.nextdns.io/profiles/{conf[0]}{path}?" + urllib.parse.urlencode(q), headers={"X-Api-Key": conf[1], "User-Agent": "site-log/1.0"})
    with urllib.request.build_opener(NoRedirect).open(r, timeout=20) as f: return json.loads(f.read(20_000_000))


def device(name):
    """The name given in the profile on the device, as Mac Watcher calls it. Anything else is not one of yours."""
    n = (name or "").lower(); return "iPad" if "ipad" in n else "phone" if "phone" in n else ""


def moment(text): return datetime.strptime(text[:19], "%Y-%m-%dT%H:%M:%S").replace(tzinfo=timezone.utc).timestamp() + float("0" + (re.search(r"\.\d+", text) or ["0"])[0])
def midnight(t): return int(datetime.fromtimestamp(t).replace(hour=0, minute=0, second=0, microsecond=0).timestamp())
def group(host):
    w = host.split("."); d = ".".join(w[-(3 if len(w) > 2 and len(w[-1]) == 2 and w[-2] in ("co", "com", "net", "org", "gov", "ac") else 2):])
    return "Apple services" if d in APPLE or host in APPLE else d


def me():
    """This Mac's Tailscale addresses, or none when Tailscale is off."""
    r = tailscale("status", "--json")
    try: return (json.loads(r.stdout).get("Self") or {}).get("TailscaleIPs") or [] if r and r.returncode == 0 else []
    except (ValueError, AttributeError): return []


def ago(secs): return f"{round(secs / 86400)} days" if secs >= 2 * 86400 else f"{round(secs / 3600)} hours"


class Lookups:
    def __init__(self, engine, ask=ask, config=config, me=me):
        self.e, self.ask, self.config, self.me = engine, ask, config, me
        self.at = self.counted = self.hold = self.down = self.refused = self.missing = 0; self.why, self.version, self.cache, self.lock = "", 0, {}, threading.Lock()
        self.set, self.names, self.trouble = {}, None, []

    # ---- collecting ----
    def run(self, stop):
        while not stop.wait(3): self.tick()

    def tick(self):
        """Every two minutes, or every ten seconds while you are looking at a device."""
        now, live = self.e.now(), getattr(self.e, "live", None)
        if now < self.hold or 0 <= now - self.at < (10 if live and any(live.wanted(d) for d in ("phone", "iPad")) else 120): return
        step, self.at = min(900, now - self.at) if self.at else 0, now; conf = self.config()
        if conf:
            self.missing = 0
            try:
                self.collect(conf)
                if not 0 <= now - self.counted < 3600: self.count(conf); self.recheck(); self.settings(conf); self.counted = now
                self.why = ""; self.down = self.refused = 0; self.e.s.set("nx_ok", int(now))
            except urllib.error.HTTPError as x:
                self.why = "key" if x.code in (401, 403) else "gone" if x.code == 404 else "busy"; self.hold = now + (300 if self.why == "busy" else 900)
            except OSError: self.why = "offline"      # asked again next time, from where it stopped
            except (ValueError, KeyError, TypeError, AttributeError): self.why = "odd"
            if self.why in ("key", "gone"): self.refused += 1
            elif self.why and self.online(): self.down += step
        else: self.missing += 1
        self.warn()

    def settings(self, conf):
        """What somebody could switch off at NextDNS without this Mac noticing."""
        self.set = self.ask(conf, "/settings/logs")["data"]; host = (self.e.s.get("phone") or {}).get("host", "")
        # Only when your devices really ask NextDNS for this Mac: without the right answer Mac Watcher does not open on them.
        if host and self.e.s.q("SELECT 1 FROM phone_dns WHERE host=? AND last>? LIMIT 1", host, self.e.now() - 7 * 86400) and (mine := self.me()):
            self.names = any((host == r["name"] or host.endswith("." + r["name"])) and r["content"] in mine for r in self.ask(conf, "/rewrites")["data"])
        else: self.names = None

    # ---- a quiet log must never look like a quiet day ----
    def online(self): return bool(self.e.s.q("SELECT 1 FROM flows f JOIN remotes r USING(remote) WHERE f.minute>=? AND f.bin>0 AND NOT r.near LIMIT 1", self.e.now() - 600))

    def month(self):
        """(lookups used this month, a normal day). The first day counted was not a whole one."""
        now = self.e.now(); day = midnight(now); first = int(datetime.fromtimestamp(now).replace(day=1, hour=0, minute=0, second=0, microsecond=0).timestamp())
        days = {int(k): v for k, v in (self.e.s.get("nx_days") or {}).items()}; whole = [v for k, v in sorted(days.items()) if k < day and v][1:][-7:]
        return sum(v for k, v in days.items() if k >= first), round(sum(whole) / len(whole)) if whole else None

    def problems(self):
        """[(name, has the log stopped, short, what is wrong, what to do)]"""
        s, now, out = self.e.s, self.e.now(), []; last = {r["device"]: r["t"] for r in s.q("SELECT device, MAX(last) t FROM phone_dns GROUP BY device")}
        if not last and not s.get("nx_ok"): return []      # never set up, or only just now
        add = lambda *a: out.append(a); redo = "Mac Watcher picks it up by itself within two minutes, and collects what it missed of the last days."
        if self.missing >= 2: add("Set-up file", True, "The set-up file is missing", "Mac Watcher cannot read the NextDNS profile and key any more, so the sites of your phone and iPad are not collected", ["Put NEXTDNS_PROFILE and NEXTDNS_API_KEY back into the .env file in the Mac Watcher folder.", redo, "Removed them on purpose? Then mark it as expected."]); return out
        if self.refused >= 2:
            gone = self.why == "gone"; add("Key", True, "The NextDNS profile is gone" if gone else "NextDNS refused the key", ("The NextDNS profile no longer exists" if gone else "NextDNS no longer accepts the key") + ", so the sites of your phone and iPad are not collected", ["Sign in at my.nextdns.io and " + ("look up the ID of your profile." if gone else "copy the key from your Account page."), f"Put it into the .env file in the Mac Watcher folder, after {'NEXTDNS_PROFILE' if gone else 'NEXTDNS_API_KEY'}=.", redo]); return out
        if self.down >= 3600:
            add("Connection", True, "NextDNS cannot be read", "Mac Watcher has not been able to read the site log for over an hour, although this Mac is online" + (": NextDNS answers in a form it does not know" if self.why == "odd" else ": NextDNS says it is asked too often" if self.why == "busy" else ""), ["Open my.nextdns.io. If that does not load either, NextDNS has a problem and it will come back by itself.", "Does Little Snitch or a blocker stop python3 from reaching api.nextdns.io? Allow it.", redo]); return out
        used, normal = self.month(); quiet = now - max(last.values(), default=now); left = (datetime.fromtimestamp(now).replace(day=28) + timedelta(days=4)).replace(day=1); ends = left.strftime("1 %B"); days = (left.date() - datetime.fromtimestamp(now).date()).days
        if self.set and (self.set.get("enabled") is False or (self.set.get("drop") or {}).get("domain")): add("Logging", True, "Logging is off at NextDNS", "Logging " + ("is switched off" if self.set.get("enabled") is False else "of site names is switched off") + " at NextDNS, so nothing is recorded for your phone and iPad", ["Open my.nextdns.io, Settings, Logs, and turn on Enable Logs and Log domains."])
        elif self.set and 0 < self.set.get("retention", KEPT * 86400) < 86400: add("Logging time", False, "NextDNS deletes the log too soon", "NextDNS keeps the site log for less than a day, so whatever your devices do while this Mac is off is lost", ["Open my.nextdns.io, Settings, Logs, and set Retention to 1 week."])
        if .97 * FREE <= used < 1.1 * FREE and quiet > 3 * 3600: add("Free lookups", True, "The free lookups are used up", f"The {FREE:,} free lookups of this month are used up, so the site log has stopped until {ends}. The internet on your devices is not affected", [f"Nothing breaks: the log starts again by itself on {ends}.", "Leave Apple's sites out of the profile on both devices, and turn on Cache Boost at NextDNS, to need fewer."])
        elif .8 * FREE <= used < 1.02 * FREE and used + (normal or used / max(1, 32 - days)) * days > FREE: add("Free lookups, soon", False, "The free lookups are running out", f"{used:,} of {FREE:,} free lookups are used. At this pace the site log stops before {ends}", ["Nothing breaks: past the limit only the log pauses, not the internet on your devices.", "Turn on Cache Boost at NextDNS, and leave Apple's sites out of the profile on both devices, to need fewer."])
        if not any(p[1] for p in out) and now - (s.get("nx_ok") or 0) < 900:
            on = {d["name"]: d["on"] for d in self.e.devices.view(5)} if getattr(self.e, "devices", None) and any(now - t > 12 * 3600 for t in last.values()) else {}
            for d, t in last.items():
                still, seen = now - t, (s.q("SELECT MAX(last) t FROM phone_flow WHERE device=?", d)[0]["t"] or 0) - t; soon, late = (12, 48) if d == "phone" else (72, 168)
                if seen > 7200 and still > 7200 or on.get(d) and still > soon * 3600 or still > late * 3600:
                    add(f"{d} is quiet", True, "Nothing has come in for a while", f"Nothing from your {d} in the site log for {ago(still)}" + (", although it is in use" if seen > 7200 else ", although it is online" if on.get(d) else ""), [f"On the {d}, open Settings, General, VPN & Device Management, DNS. NextDNS must be chosen there. If it is missing, install its profile again.", "Another VPN switched on? It takes over the lookups while it runs.", f"Was the {d} off or not used all that time? Then all is well, and this closes by itself."])
        other = s.get("nx_other") or {}
        if other.get("n", 0) >= 50 and now - other.get("t", 0) < 86400: add("Unknown device", False, "", f"A device {'called ' + other['name'] if other.get('name') else 'without a name'} uses your site log. Its sites are not shown, because its name says neither iPhone nor iPad, but they use up the free lookups", ["Make a new profile at apple.nextdns.io with iPhone or iPad in the device name, and install it over the old one.", "Not one of your devices? Then somebody has your profile ID. Make a new profile at NextDNS and use that one."])
        if self.names is False: add("Address of this Mac", False, "", "NextDNS does not know where this Mac is, so Mac Watcher may not open on your phone and iPad", [f"Open my.nextdns.io, Settings, Rewrites. Remove the old entry for this Mac, if there is one, and add: {(s.get('phone') or {}).get('host', '')} with the address {(self.me() or ['shown in the Tailscale app'])[0]}.", "Then close Mac Watcher on the device and open it again."])
        return out

    def warn(self):
        """Says it once when something goes wrong and closes it by itself when it works again."""
        s, bad = self.e.s, self.problems(); was = s.get("nx_bad") or []; self.trouble = bad
        for name, _, _, text, _ in bad:
            if name not in was: self.e.alert("sitelog", "look", "Site log", name, text)
        for name in was:
            if name not in [b[0] for b in bad]: self.e.over("sitelog", "Site log", name, f"Site log, {name[0].lower() + name[1:]}: solved")
        if [b[0] for b in bad] != was: s.set("nx_bad", [b[0] for b in bad])

    def collect(self, conf):
        s = self.e.s; last = s.get("nx_at") or 0; start = max(last - LATE, self.e.now() - KEPT * 86400); kept = self.set.get("retention") or KEPT * 86400; had = set(s.get("nx_seen") or []); rows, cursor = [], None
        for _ in range(200):
            r = self.ask(conf, "/logs", limit=1000, **{"from": int(start)}, **({"cursor": cursor} if cursor else {})); rows += r["data"]; cursor = ((r.get("meta") or {}).get("pagination") or {}).get("cursor")
            if not cursor: break
        new, keys, top, other = {}, [], last, dict(s.get("nx_other") or {})
        if last and self.e.now() - max(last, s.get("nx_ok") or 0) > min(kept, KEPT * 86400) or cursor:
            t = lambda x: datetime.fromtimestamp(x).strftime("%-d %b, %H:%M"); s.event("gap", f"Site log: some sites after {t(last or start)} are missing, because " + ("there were too many to collect at once" if cursor else "this Mac was off for longer than NextDNS keeps them"))
        for r in rows:
            host, who = str(r.get("domain") or "").lower().rstrip("."), (r.get("device") or {}); d = device(who.get("name")); k = f"{r['timestamp']}|{who.get('id')}|{host}"; t = moment(r["timestamp"])
            top = max(top, t)
            keys.append((t, k))
            if k not in had and not d: other = dict(name=str(who.get("name") or "")[:40], n=(other.get("n", 0) if t - other.get("t0", 0) < 86400 else 0) + 1, t=max(t, other.get("t", 0)), t0=other.get("t0", t) if t - other.get("t0", 0) < 86400 else t)
            if k in had or not d or len(host) > 253 or not SITE.fullmatch(host) or host.endswith((".arpa", ".local")): continue
            n = new.setdefault((d, midnight(t), host), [0, t, t]); n[0] += 1; n[1] = min(n[1], t); n[2] = max(n[2], t)
        def work():
            for (d, day, host), (n, a, z) in new.items():
                s.x("""INSERT INTO phone_dns VALUES(?,?,?,?,?,?) ON CONFLICT(device,day,host) DO UPDATE SET n=n+excluded.n, first=MIN(first,excluded.first), last=MAX(last,excluded.last)""", d, day, host, n, int(a), int(z))
            s.set("nx_other", other); s.set("nx_at", top); s.set("nx_seen", [k for t, k in keys if t > top - LATE - 5])
        with self.e.lock: s.tx(work)
        if new:
            self.version += 1; self.judge({(d, h) for d, _, h in new}); self.light(new)

    def judge(self, pairs):
        g = None
        for d, host in sorted(pairs):
            hit = self.e.feeds.match("", host)
            if not hit: continue
            g = g or self.guess(); was = self.e.s.q("SELECT app FROM findings WHERE kind='malware-phone' AND value=?", f"{d}|{host}")
            self.e.alert("malware-phone", "danger", was[0]["app"] if was else g.app(host), f"{d}|{host}", f"Your {d} looked up {host}: {hit['what'].lower()}, listed by {hit['list']}")

    def recheck(self):
        """The lists grow every day: a site looked up yesterday may be known as malware today."""
        told = {r["value"] for r in self.e.s.q("SELECT value FROM findings WHERE kind='malware-phone'")}
        self.judge({(r["device"], r["host"]) for r in self.e.s.q("SELECT DISTINCT device, host FROM phone_dns WHERE last>?", self.e.now() - 2 * 86400) if f"{r['device']}|{r['host']}" not in told})

    def count(self, conf):
        """NextDNS counts every lookup of the month, but only keeps a week. So each day's total is written down here."""
        days, today = self.e.s.get("nx_days") or {}, midnight(self.e.now()); d = datetime.fromtimestamp(today)
        for back in range(KEPT):
            a = int((d - timedelta(days=back)).timestamp())
            if back > 1 and str(a) in days: continue
            days[str(a)] = sum(int(r["queries"]) for r in self.ask(conf, "/analytics/devices", **{"from": a, "to": int((d - timedelta(days=back - 1)).timestamp())})["data"])
        self.e.s.set("nx_days", {k: v for k, v in days.items() if int(k) > today - 70 * 86400})

    # ---- showing ----
    def guess(self):
        s = self.e.s
        return Guess(s.q("SELECT DISTINCT app, host FROM phone_flow WHERE host<>''") + [dict(app=app_name(r["bundle"]), host=r["domain"]) for r in s.q("SELECT DISTINCT bundle, domain FROM phone_net")])

    def spots(self, since):
        """{site: where it is}, only for sites whose address this Mac already knows. No name is ever looked up to draw it."""
        got = {}
        for table in ("hosts", "phone_flow"):
            for r in self.e.s.q(f"""SELECT h.host, r.lat, r.lon, r.city, r.cc, r.org FROM {table} h JOIN remotes r USING(remote) WHERE r.lat IS NOT NULL AND NOT r.near AND h.host IN (SELECT host FROM phone_dns WHERE last>?) ORDER BY h.last""", since): got[r.pop("host")] = r
        return got

    def light(self, new):
        """A line on the globe for what was looked up just now, while you are watching."""
        live, now = getattr(self.e, "live", None), self.e.now()
        for d in {k[0] for k in new}:
            if not live or not live.wanted(d) or (live.state.get(d) or {}).get("mode"): continue
            at = self.spots(now - 600); g = self.guess(); items = [dict(app=g.app(h), out=0, near=False, first=False, bad=bool(self.e.feeds.match("", h)), host=h, looked=v[0], **{"in": 0}, **at[h]) for (x, _, h), v in new.items() if x == d and h in at and now - v[2] < 600]
            if items:
                with live.lock: live.seq += 1; live.new.append((live.seq, int(time.time()), d, items[:40]))

    def view(self, d, full=False):
        """None when this device has no site log."""
        s, now = self.e.s, self.e.now()
        if not s.q("SELECT 1 FROM phone_dns WHERE device=? LIMIT 1", d) or not self.config() and (not self.trouble or s.q("SELECT 1 FROM findings WHERE kind='sitelog' AND value='Set-up file' AND status='normal'")): return None      # removed on purpose
        day = midnight(now); key = (self.version, day, bool(full), len(self.e.feeds.hosts), int(now // 600))
        with self.lock: old = self.cache.get((d, bool(full)))
        if not old or old[0] != key:
            old = (key, self.build(d, day, full))
            with self.lock: self.cache[d, bool(full)] = old
        used, daily = self.month(); mine = [p for p in self.trouble if not p[0].endswith(" is quiet") or p[0].startswith(d + " ")]
        return dict(old[1], why=self.why, at=s.get("nx_ok"), used=used, free=FREE, daily=daily, stopped=next((p[2] for p in mine if p[1]), ""), trouble=[p[3] for p in mine])

    def build(self, d, day, full):
        s, e = self.e.s, self.e; g = self.guess(); bad = lambda h: bool(e.feeds.match("", h)); since = day - 6 * 86400
        rows = s.q("SELECT host, day, n, last FROM phone_dns WHERE device=? AND day>=? ORDER BY last DESC", d, since); today = [r for r in rows if r["day"] == day]
        def groups(rows, most):
            out = {}
            for r in rows:
                x = out.setdefault(group(r["host"]), dict(site=group(r["host"]), n=0, last=0, bad=False, hosts={})); x["n"] += r["n"]; x["last"] = max(x["last"], r["last"])
                h = x["hosts"].setdefault(r["host"], dict(site=r["host"], n=0, last=0, bad=bad(r["host"]))); h["n"] += r["n"]; h["last"] = max(h["last"], r["last"]); x["bad"] |= h["bad"]
            return [dict(x, hosts=sorted(x["hosts"].values(), key=lambda h: (-h["bad"], -h["n"]))[:25]) for x in sorted(out.values(), key=lambda x: (-x["bad"], -x["n"]))][:most]
        apps, spots, places = {}, self.spots(since), {}
        for r in today:
            a = g.app(r["host"])
            if a != UNSURE: apps[a] = apps.get(a, 0) + r["n"]
        for r in rows:
            p = spots.get(r["host"])
            if not p: continue
            q = places.setdefault((p["lat"], p["lon"]), dict(p, n=0, bad=False, apps=[], last=0)); q["n"] += r["n"]; q["bad"] |= bad(r["host"]); q["last"] = max(q["last"], r["last"]); site = group(r["host"])
            if site not in q["apps"] and len(q["apps"]) < 4: q["apps"].append(site)
        name = lambda h: (lambda a: "" if a == UNSURE else a)(g.app(h))
        out = dict(sites=len({group(r["host"]) for r in today}), n=sum(r["n"] for r in today), last=rows[0]["last"] if rows else s.q("SELECT MAX(last) t FROM phone_dns WHERE device=?", d)[0]["t"], bad=sum(bad(h) for h in {r["host"] for r in rows}),
                   top=[{k: x[k] for k in ("site", "n", "bad")} for x in groups(today, 7)], apps=[dict(app=a, n=n) for a, n in sorted(apps.items(), key=lambda x: -x[1])[:6]],
                   recent=[dict(t=r["last"], app=name(r["host"]), site=r["host"], bad=bad(r["host"])) for r in today[:60]], places=sorted(places.values(), key=lambda p: -p["n"])[:60])
        if full:
            out["days"] = []
            for t in sorted({r["day"] for r in rows}, reverse=True): l = [r for r in rows if r["day"] == t]; out["days"].append(dict(day=t, n=sum(r["n"] for r in l), sites=len({group(r["host"]) for r in l}), groups=groups(l, 80)))
            for x in out["days"]:
                for y in x["groups"]:
                    for h in y["hosts"]: h["app"] = name(h["site"])
        return out
