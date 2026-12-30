"""Takes samples from the sources, places them on the map, stores them and runs the watches."""
import ipaddress, os, re, sys, threading, time
from collections import OrderedDict
from . import geo as G
from .check import Check
from .sources import public
from .apps import Known, Procs, app_name, bundle_name, is_browser, signer, simulated, team
from .sources import missed, when

LEARN = 24 * 3600        # first day: write down what is normal, raise nothing except malware
APP_SETTLE = 3600        # a new app raises one finding, not one for every address in its first hour
# These talk to whatever you open or type, so a new company there means nothing by itself.
GENERAL = {"Safari", "Google Chrome", "Firefox", "Arc", "Brave Browser", "Microsoft Edge", "Orion", "Opera", "Vivaldi",
           "Tor Browser", "tor", "WebKit", "curl", "wget", "node", "Python", "python3", "python3.13", "python3.9", "git",
           "git-remote-http", "git-remote-https", "ssh", "Burp Suite Professional", "Burp Suite Community Edition",
           "Proxyman", "Wireshark", "nmap", "DNS lookups", "macOS downloads", "Certificate checks", "com.docker.backend",
           "Docker", "openvpn", "Tunnelblick", "tailscaled", "Tailscale", "nessusd"}


# Each of these is an event of its own. "Expected" covers the time it happened, not the next time.
ONCE = {"protection", "permission", "startup", "trust", "maker", "router", "blind", "door", "power", "device", "upload", "way", "repair"}
TOOLBOX = ("/opt/homebrew/", "/usr/local/", os.path.expanduser("~/.nvm/"))       # second copies of curl, git or python here are normal for a developer
BREWED = re.compile(r"(?:^|[./])(?:opt/homebrew|usr/local)/(?:Cellar|Caskroom)/")
# Signs that mean more together. Installing any normal app gives two or three at once, so without a known developer they are urgent, and with one they share a calm card.
SIGNS = {"new-app": ("new", "went online for the first time"), "tool": ("new", "went online for the first time"), "program": ("new", "was downloaded and ran"), "startup": ("stays", "starts by itself"),
         "permission": ("reaches", "was given a permission: {}"), "keys": ("reads", "can read what you type"), "door": ("opens", "lets other devices connect"), "beat": ("reports", "contacts {} on a timer"),
         "upload": ("sends", "sent far more than usual"), "seek": ("seeks", "looked for many sites that do not exist"), "secrets": ("reads", "opened saved passwords or cookies"), "suspect": ("suspect", "contacted an address on a list of possible attackers"), "maker": ("maker", "has another developer than before")}
# Browsers for testing web pages. They carry no developer's signature, so they are calm only in Playwright's own folder and when one of these started them.
TESTERS = os.path.expanduser("~/Library/Caches/ms-playwright/")
STARTERS = {"claude", "Claude", "Terminal", "iTerm2", "Warp", "Ghostty", "kitty", "Alacritty", "WezTerm"}
REMOTE_TOOLS = {"Jump Desktop Connect", "AnyDesk", "TeamViewer", "TeamViewer Host", "RustDesk", "Splashtop Streamer", "ChromeRemoteDesktopHost"}


def own_device(who):
    """An address inside Tailscale belongs to one device for good. Any other address, or a company, can be somebody else tomorrow."""
    try: a = ipaddress.ip_address(who)
    except ValueError: return False
    return a in ipaddress.ip_network("100.64.0.0/10" if a.version == 4 else "fd7a:115c:a1e0::/48")


def expected(kind, value):
    """What pressing Expected does, in words."""
    if kind in ONCE: return "This one was fine. The next one is shown again"
    if kind == "remote": return "Stay quiet about this device from now on" if own_device(value) else "Stay quiet about this visitor for 12 hours"
    return "Stay quiet about this from now on"


def regular(times):
    """The gap in seconds if these contacts keep to a timer, else 0. People and websites are never this even."""
    t = [b for a, b in zip([None] + times, times) if a is None or b - a > 20]
    gaps = sorted(b - a for a, b in zip(t, t[1:]))
    if len(gaps) < 12: return 0
    mid = gaps[len(gaps) // 2]
    return mid if sum(abs(g - mid) <= max(5, mid * .15) for g in gaps) >= .85 * len(gaps) else 0


class Engine:
    def __init__(self, store, geo, feeds, publish=lambda m: None, now=time.time, live=True):
        self.s, self.geo, self.feeds, self.publish, self.now = store, geo, feeds, publish, now
        self.upto = self.offs = None
        self.halts = None          # what is blocked now, filled at the first sample
        self.procs, self.known, self.where = Procs(), Known(store), {}
        self.lock = threading.RLock()
        self.cache, self.alone = OrderedDict(), {}
        self.snitch_at, self.began, self.unsure = 0, time.time(), []
        self.read_to = self.read_before = store.get("read_to") or store.q("SELECT MAX(last) t FROM reads")[0]["t"] or 0      # Santa's log is read again from the top after a restart, but judged only once: by then nobody can say who started what
        self.check, self.held = Check(self), []
        self.last = {}
        if not self.s.get("started"):
            self.s.set("started", int(now())); self.s.set("learn_until", int(now()) + LEARN)
        self.burst, self.waiting, self.sending, self.trails = {}, {}, set(), {}
        self.home = self.s.get("home") or self._guess_home()
        self.knock_fails = 0
        if live: self.s.x("UPDATE uses SET end=start WHERE end IS NULL")      # left open by the last run: real length unknown

    # ---- home ----
    def _guess_home(self):
        tz = os.path.realpath("/etc/localtime").split("zoneinfo/")[-1]
        z = G.zone_coords(tz)
        if not z:
            return dict(lat=0, lon=0, label="Set your city", approx=True)
        return dict(lat=z[1], lon=z[2], label="Location not set", approx=True)

    def follow(self, lat, lon, label):
        """The location helper reported where the Mac is. A city picked by hand wins until it is cleared."""
        if self.home.get("fixed"):
            return
        if self.home["approx"] or label != self.home["label"] or G.km(lat, lon, self.home["lat"], self.home["lon"]) > 3:
            self.set_home(lat, lon, label, fixed=False)

    def set_home(self, lat, lon, label, fixed=True):
        with self.lock:
            old = self.home
            self.home = dict(lat=float(lat), lon=float(lon), label=str(label)[:60], approx=False, fixed=fixed)
            if not old["approx"] and G.km(old["lat"], old["lon"], self.home["lat"], self.home["lon"]) > 150:
                self.s.x("UPDATE remotes SET rtt=NULL")      # reply times measured somewhere else prove nothing here
            self.s.set("home", self.home)
            self.cache.clear()
            for r in self.s.q("SELECT remote, lat, lon, rtt FROM remotes WHERE rtt IS NOT NULL AND lat IS NOT NULL"):
                self.s.x("UPDATE remotes SET near=? WHERE remote=?", int(self._too_fast(r["lat"], r["lon"], r["rtt"])), r["remote"])

    def moved(self, geo):
        """A new list of locations. Known addresses are looked up again, and a place that only moved on the list is not a first contact."""
        with self.lock:
            self.geo = geo; self.cache.clear()
            def work():
                for r in self.s.q("SELECT remote, ip, rtt FROM remotes WHERE ip<>''"):
                    g = geo.lookup(r["ip"]); near = int(bool(r["rtt"] and g["lat"] is not None and self._too_fast(g["lat"], g["lon"], r["rtt"])))
                    self.s.x("UPDATE remotes SET cc=?, region=?, city=?, lat=?, lon=?, asn=?, org=?, near=? WHERE remote=?", g["cc"], g["region"], g["city"], g["lat"], g["lon"], g["asn"], g["org"], near, r["remote"])
                for kind, col in (("company", "org"), ("country", "cc")): self.s.x(f"INSERT OR IGNORE INTO seen SELECT f.app, ?, r.{col}, MIN(f.minute) FROM flows f JOIN remotes r USING(remote) WHERE r.{col}<>'' AND (?='company' OR NOT r.near) GROUP BY 1, 3", kind, kind)
            self.s.tx(work)

    def _too_fast(self, lat, lon, rtt):
        d = G.km(self.home["lat"], self.home["lon"], lat, lon)
        return not G.possible(d, rtt, 2500 if self.home["approx"] else 300)

    # ---- places ----
    def remote(self, row):
        key = row["ip"] or row["host"]
        r = self.cache.get(key)
        if r is None:
            got = self.s.q("SELECT * FROM remotes WHERE remote=?", key)
            if got:
                r = got[0]
            else:
                r = dict(remote=key, ip=row["ip"], host=row.get("host", ""), rtt=None, near=0, bad=None,
                         cc="", region="", city="", lat=None, lon=None, asn=0, org="")
                if row["ip"]:
                    r.update(self.geo.lookup(row["ip"]))
                self.s.x("""INSERT INTO remotes(remote,ip,host,cc,region,city,lat,lon,asn,org) VALUES(?,?,?,?,?,?,?,?,?,?)""",
                         key, r["ip"], r["host"], r["cc"], r["region"], r["city"], r["lat"], r["lon"], r["asn"], r["org"])
            self.cache[key] = r
            if len(self.cache) > 5000:
                self.cache.popitem(last=False)
        if row.get("host") and row["host"] != r["host"]:
            r["host"] = row["host"]; self.s.x("UPDATE remotes SET host=? WHERE remote=?", r["host"], key)
        rtt = row.get("rtt")
        if rtt and (r["rtt"] is None or rtt < r["rtt"]):
            r["rtt"] = rtt
            if r["lat"] is not None:
                r["near"] = int(self._too_fast(r["lat"], r["lon"], rtt))
            self.s.x("UPDATE remotes SET rtt=?, near=? WHERE remote=?", rtt, r["near"], key)
        return r

    def kin(self, rem, host):
        """An address nobody timed yet, such as a blocked one. If the same site of the same owner is proven to answer from near you elsewhere, this one does too: right in 93 of 100 cases, where the owner's registered city was nearly always wrong. A timing of its own always wins."""
        if rem["near"] or rem["rtt"] or rem["lat"] is None or not rem["asn"] or not host: return
        key, now = (host.lower(), rem["asn"]), self.now()
        if now - self.alone.get(key, -1e9) < 600: return
        if self.s.q("SELECT 1 FROM hosts h JOIN remotes r USING(remote) WHERE h.host=? AND r.asn=? AND r.near=1 AND r.rtt IS NOT NULL LIMIT 1", *key): rem["near"] = 1; self.s.x("UPDATE remotes SET near=1 WHERE remote=?", rem["remote"]); return
        if len(self.alone) > 4000: self.alone.clear()
        self.alone[key] = now

    # ---- samples ----
    def nettop_sample(self, rows):
        # Little Snitch counts the same bytes, so when it is live nettop only adds timing.
        # Until it is clear that Little Snitch went silent the rows wait here, so the first minute of silence is not lost.
        self.check.beat("nettop"); self.agent("witness", rows)
        for r in rows:
            name, r["path"] = self.procs.app(r["pid"], r["short"]); r["app"] = self.known.name(r["path"], name); signer(r["path"])      # checked here, because it can take seconds and nothing may wait for it later
            self.trail(app_name(self.procs.paths.get(r["pid"], "") or r["path"]).lstrip("-"), self.procs.chain(r["pid"]))
            self.check.missed += r["bin"] + r["bout"]
        if (self.snitch_at or self.s.get("snitch_seen")) and self.check.quiet("snitch") < 60 and "snitch" not in self.check.now:          # also right after a start: Little Snitch reports those seconds too
            with self.lock:
                for r in rows: self.remote(r)
                if rows: self.held.append((int(self.now()), [dict(r) for r in rows]))
        else:
            self.release(); self.sample(rows)

    def agent(self, what, *a):
        """Tells the agent recorder. It must never get in the way of recording."""
        try:
            if getattr(self, "agents", None): getattr(self.agents, what)(*a)
        except Exception as x: print("agents:", type(x).__name__, x, file=sys.stderr, flush=True)

    def trail(self, leaf, via):
        """Remembers who starts what, so the tree can show every step. Noted again after five minutes at most."""
        now, key = int(self.now()), (leaf, " > ".join(via))
        if not leaf or not via or now - self.trails.get(key, 0) < 300: return
        if len(self.trails) > 3000: self.trails.clear()
        self.trails[key] = now
        with self.lock: self.s.x("INSERT INTO chains VALUES(?,?,?,?) ON CONFLICT DO UPDATE SET last=excluded.last", *key, now, now)

    def starter(self, pid):
        """Claude or the terminal that a program goes back to, or "". Names are checked, so a look-alike does not count."""
        if pid not in self.procs.parents: self.procs.refresh()
        for _ in range(12):
            if pid <= 1: break
            path = self.procs.paths.get(pid, "")
            if path.startswith("/") and self.known.name(path) in STARTERS: return self.known.name(path)
            pid = self.procs.parents.get(pid, 0)
        return ""

    def tester(self, ts, path, by):
        self.agent("blame", "tester", ts, 0); self.finding(ts, "tester", "look", "Playwright's test browser", "", "", f"Playwright's test browser ran, started by {by}", detail=path)

    def settle(self):
        """A test browser is often gone before its starter could be read. Little Snitch may still name it. If nobody can within 45 seconds, it is urgent after all."""
        for r in list(self.unsure):
            seen = self.s.q("SELECT app FROM tools WHERE last>=? AND substr(path,1,?)=? ORDER BY last DESC", r["ts"] - 60, len(TESTERS), TESTERS); by = next((x["app"] for x in seen if x["app"] in STARTERS), "")
            if by or self.now() - r["ts"] > 45:
                self.unsure.remove(r)
                if by: self.tester(r["ts"], r["path"], by)
                else: self.read(r, sure=True)
        done = min([self.read_to] + [r["ts"] - 1 for r in self.unsure])      # what is still undecided is looked at again
        if done > (self.s.get("read_to") or 0): self.s.set("read_to", done)

    def read(self, r, sure=False):
        """From Santa: a program opened the file where a browser keeps passwords or cookies. The browser itself and macOS's own services never get here."""
        if self.was_off(r["ts"]): return
        from .access import runner
        if not sure:
            if r["ts"] <= self.read_before: return
            self.read_to = max(self.read_to, r["ts"])
        path, owner, kind = r["path"], r["owner"], r["kind"]; sort, who = signer(path); name = self.known.name(path); tool = bool(runner(path)) or bool(runner(path.lower())) or path.startswith(("/bin/", "/usr/bin/", "/sbin/", "/usr/sbin/"))      # cp, cat or python can be anybody's
        if sort == "apple" and not tool: return
        if tool: name = os.path.basename(path)      # Python inside Xcode is still Python
        above = self.procs.chain(r["ppid"]) if r.get("ppid", 0) > 1 else []; near = app_name(self.procs.paths.get(r.get("ppid", 0), "")).lstrip("-"); by = " > ".join(above + [near] if near and near not in above[-1:] else above); note = path + (f"\nStarted by {by}" if by else "")
        if kind == "keychain" and path.startswith(TESTERS) and not sure:      # its own entry. Passwords and cookies of a real browser stay urgent, whoever asks
            start = self.starter(r.get("ppid", 0))
            if start: self.tester(r["ts"], path, start)
            else: self.unsure.append(r)
            return
        with self.lock: self.s.x("INSERT INTO reads VALUES(?,?,?,1,?,?) ON CONFLICT DO UPDATE SET n=n+1, last=MAX(last,excluded.last)", path, owner, kind, r["ts"], r["ts"])
        if kind == "keychain" and (sort in ("store", "developer", "apple")): return      # every signed app opens the Keychain for its own entries, and macOS guards the rest
        what = "your Keychain, where passwords are kept" if kind == "keychain" else f"the {'saved passwords' if kind == 'passwords' else 'cookies'} of {'the browser ' if owner == 'Arc' else ''}{owner}"
        self.agent("blame", "secrets", r["ts"], r.get("ppid", 0))
        if tool or sort in ("none", "unknown"): self.finding(r["ts"], "secrets", "danger", name, f"{owner} {kind}", "", f"{name}{', which runs scripts and commands,' if tool else ', a program without a known developer,' if sort == 'none' else ''} opened {what}" + (". Cookies can be enough to use your accounts without a password" if kind == "cookies" else ""), detail=note)
        else: self.finding(r["ts"], "secrets", "look", name, f"{owner} {kind}", "", f"{name} opened {what} for the first time. {who}", detail=note)

    def release(self):
        """Counts what nettop saw while Little Snitch said nothing."""
        with self.lock: held, self.held = self.held, []
        for ts, rows in held: self.sample(rows, ts)

    def snitch_sample(self, rows, fresh=False, upto=None):
        """Called when Little Snitch wrote something. fresh: it just began a new file and was not recording for a few seconds. upto: the time of the last line in the old one."""
        if not self.snitch_at: self.s.set("snitch_seen", True)
        self.snitch_at = time.time()
        if fresh: self.release()
        else:
            with self.lock: self.held = [h for h in self.held if upto and h[0] > upto]
        missed, back = self.check.missed, self.check.quiet("snitch") > 60; self.check.beat("snitch")
        if rows or back: self.check.beat("rows")
        else: self.check.missed = missed
        for r in rows:
            r["app"] = self.known.name(r["path"]); signer(r.get("tool") or r["path"])
        self.incoming([r for r in rows if r.get("incoming")], int(self.now()))
        self.sample([r for r in rows if not r.get("incoming")]); self.reached(rows)

    def reached(self, rows):
        """Notes how far Little Snitch's log has been counted, so the next start goes on exactly there."""
        try: last = max((when(r["ts"]) for r in rows if r.get("ts")), default=0)
        except ValueError: return
        if last > (self.upto or 0): self.upto = last; self.s.set("snitch_upto", last)

    def catch_up(self, alive, until, look=missed):
        """Adds what Little Snitch logged while Mac Watcher was not running, from the last line it counted. Nothing counts twice."""
        since = self.s.get("snitch_upto") or (alive + 30 if alive else 0)          # without a last line: alive is noted every 30 seconds
        if not since or since >= until: return 0
        n = 0
        for ts, rows in look(since, until):
            for r in rows: r["app"] = self.known.name(r["path"]); signer(r.get("tool") or r["path"])
            self.incoming([r for r in rows if r.get("incoming")], ts); self.sample([r for r in rows if not r.get("incoming")], ts); self.reached(rows); n += len(rows)
        return n

    def incoming(self, rows, ts, live=True):
        with self.lock:
            for r in rows:
                self.s.x("""INSERT INTO incoming VALUES(?,?,?,?,?,?,?) ON CONFLICT DO UPDATE SET n=n+excluded.n, last=MAX(last,excluded.last), first=MIN(first,excluded.first),
                    host=CASE WHEN excluded.host<>'' THEN excluded.host ELSE host END""", r["app"], r["ip"], r["host"], r["port"], r["conns"], ts, ts)
                if live and public(r["ip"]):
                    self.finding(ts, "incoming", "look", r["app"], r["ip"], "", f"{r['ip']}, from the internet and not your own network, connected to {r['app']} on this Mac")

    def tool(self, g, rem, ts):
        """A program run by another app, like a script in Terminal. Little Snitch's own view files it under the app and it goes unseen."""
        path, name = g["tool"], app_name(g["tool"])
        new = not self.s.q("SELECT 1 FROM tools WHERE path=? LIMIT 1", path)
        self.s.x("INSERT INTO tools VALUES(?,?,?,?,?,?) ON CONFLICT DO UPDATE SET last=MAX(last,excluded.last), first=MIN(first,excluded.first)", g["app"], name, path, rem["remote"], ts, ts)
        if new and path.startswith(TESTERS) and g["app"] in STARTERS: return self.tester(ts, path, g["app"])
        if new and ts >= self.s.get("learn_until", 0) and signer(path)[0] == "none":
            self.finding(ts, "tool", "look", name, path, rem["remote"], f"{name}, a program without a known developer, went online for the first time. {g['app']} started it")

    def beat(self, g, rem, ts):
        """Malware often reports to its owner on a timer. So do most updaters, so only programs without a known developer are watched."""
        path = g.get("tool") or g.get("path", "")
        if not g["conns"] or not public(rem["ip"]) or signer(path)[0] != "none": return
        host = g.get("host") or rem["ip"]
        self.s.x("INSERT OR IGNORE INTO beats VALUES(?,?,?)", path, host, ts)
        gap = regular([r["ts"] for r in self.s.q("SELECT ts FROM beats WHERE path=? AND host=? ORDER BY ts DESC LIMIT 60", path, host)][::-1])
        if gap:
            every = f"{round(gap / 60)} minutes" if gap >= 90 else f"{round(gap)} seconds"
            self.finding(ts, "beat", "look", app_name(path), host, rem["remote"], f"{app_name(path)}, a program without a known developer, contacts {host} about every {every}")

    def was_off(self, t):
        """True for a moment in which you had switched Mac Watcher off. Other logs may cover it, but it is not taken in."""
        if self.offs is None: self.offs = self.s.get("offs") or []
        return any(a <= t <= z for a, z in self.offs)

    def program(self, p):
        """From Santa: a program without a known developer ran, online or not. Things you build yourself do too, so only downloads raise a finding."""
        if self.was_off(p["ts"]): return
        home = os.path.expanduser("~")
        with self.lock:
            new = self.s.x("INSERT OR IGNORE INTO programs VALUES(?,?,?,?,?)", p["path"], p["url"], int(p["blocked"]), p["ts"], p["ts"]).rowcount == 1
            self.s.x("UPDATE programs SET last=MAX(last,?), blocked=MAX(blocked,?) WHERE path=?", p["ts"], int(p["blocked"]), p["path"])
            name = app_name(p["path"])
            if p["blocked"]: self.finding(p["ts"], "program", "look", name, p["path"], "", f"Santa stopped {name} from running")
            elif new and not p["signed"] and (p["url"] or p["path"].startswith((home + "/Downloads/", "/Users/Shared/"))):
                self.finding(p["ts"], "program", "look", name, p["path"], "", f"{name}, a downloaded program without a known developer, ran for the first time")

    def remote_tool(self, items, ts):
        """A screen being watched sends hundreds of times more than an idle remote control app: over 1 MB a minute against 5 KB."""
        for i in items:
            if self.known.base(i["app"]) in REMOTE_TOOLS and i["out"]:
                k = (i["app"], i["org"] or i["ip"]); b = self.burst.setdefault(k, dict(rows=[], open=False)); b["rows"].append((ts, i["out"]))
        for (app, who), b in self.burst.items():
            b["rows"] = [r for r in b["rows"] if ts - r[0] < 60]; big = sum(r[1] for r in b["rows"]) > 300_000
            if big:
                b["at"] = ts; new = not b["open"]
                if new:
                    b["open"] = True; self.use("remote", app, who)
                self.finding(ts, "remote", "danger", app, who, "", f"This Mac's screen looks to be shared through {app}, with someone on {who}", again=new)
            elif b["open"] and ts - b["at"] > 120:
                b["open"] = False; self.use("remote", app, who, end=True)

    def device(self, kind, name, on):
        """From Micro Snitch: a camera or microphone switched on. macOS should name the app within seconds."""
        t = self.now()
        if kind and on:
            self.waiting[(kind, name)] = t
        elif kind:
            self.waiting.pop((kind, name), None)
        for (k, n), since in list(self.waiting.items()):
            if t - since < 8: continue
            del self.waiting[(k, n)]
            if not self.s.q("SELECT 1 FROM uses WHERE kind=? AND (end IS NULL OR end>=?) AND start>=? LIMIT 1", k, since - 5, since - 86400):
                self.alert("device", "look", n, k, f"{n} switched on, but macOS did not say which app used your {k}")

    def stop(self, g, rem, ts):
        """A block belongs to the site that was asked for: many sites can share one address. A new connection to the same site later says it is reachable again."""
        host = (g.get("host") or "").lower(); k = (g["app"], host or rem["remote"])
        if self.halts is None: self.halts = {(r["app"], r["host"] or r["remote"]): [r["last"], False] for r in self.s.q("SELECT app, remote, host, MAX(minute) last FROM stops WHERE freed IS NULL GROUP BY app, CASE WHEN host='' THEN remote ELSE host END")}
        if g["denied"]:
            self.s.x("INSERT INTO stops VALUES(?,?,?,?,?,NULL) ON CONFLICT DO UPDATE SET n=n+excluded.n, freed=NULL", ts // 60 * 60, g["app"], rem["remote"], host, g["denied"]); self.halts[k] = [ts, False]
        elif k in self.halts and ts > self.halts[k][0]:          # the connection and its first bytes can come in two reports
            self.halts[k][1] = self.halts[k][1] or g["conns"] > 0
            if not self.halts[k][1] or not g["bin"]: return
            del self.halts[k]; self.s.x("UPDATE stops SET freed=? WHERE app=? AND host=? AND (host<>'' OR remote=?) AND freed IS NULL", ts, g["app"], host, rem["remote"])

    def sample(self, rows, ts=None, live=True):
        ts = int(ts or self.now()); self.agent("net", rows, ts)
        groups = {}
        for r in rows:
            k = (r["app"], r["ip"] or r["host"], r["port"], r["proto"], r.get("host", ""), r.get("tool", ""))
            g = groups.get(k)
            if g is None:
                groups[k] = dict(r)
            else:
                for f in ("bin", "bout", "conns", "denied"):
                    g[f] += r[f]
                g["rtt"] = min((x for x in (g.get("rtt"), r.get("rtt")) if x), default=None)
        items = []; day = lambda t: int(time.mktime(time.localtime(t)[:3] + (0, 0, 0, 0, 0, -1)))
        def work():
            if day(ts) != day(self.now()): self.s.x("DELETE FROM day_totals WHERE at=?", day(ts))      # caught up on an earlier day, so its total is counted again
            for g in groups.values():
                rem = self.remote(g)
                self.s.x("""INSERT INTO flows VALUES(?,?,?,?,?,?,?,?,?) ON CONFLICT DO UPDATE SET
                    bout=bout+excluded.bout, bin=bin+excluded.bin, conns=conns+excluded.conns, denied=denied+excluded.denied""",
                         ts // 60 * 60, g["app"], rem["remote"], g["port"], g["proto"], g["bout"], g["bin"], g["conns"], g["denied"])
                if g.get("host"):          # one address often serves many sites, so names belong to the app that used them
                    self.s.x("INSERT INTO hosts VALUES(?,?,?,?) ON CONFLICT DO UPDATE SET last=MAX(last,excluded.last)", g["app"], rem["remote"], g["host"].lower(), ts); self.kin(rem, g["host"])
                # Many sites share one address, so amounts are also kept for each site and program, a quarter of an hour at a time: every time zone's midnight falls on one
                self.s.x("INSERT INTO parts VALUES(?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT DO UPDATE SET o=o+excluded.o, i=i+excluded.i, d=d+excluded.d, first=MIN(first,excluded.first), last=MAX(last,excluded.last)",
                         g["app"], ts // 900 * 900, rem["remote"], g["port"], (g.get("host") or "").lower(), app_name(g["tool"]) if g.get("tool") else "", g["bout"], g["bin"], g["denied"], ts, ts)
                self.stop(g, rem, ts)
                first = self.watch(g, rem, ts)
                if g.get("tool"): self.tool(g, rem, ts)
                if live: self.beat(g, rem, ts)
                items.append(dict(app=g["app"], ip=rem["ip"], host=g.get("host", ""), org=rem["org"], cc=rem["cc"], city=rem["city"],
                                  lat=rem["lat"], lon=rem["lon"], near=rem["near"], rtt=rem["rtt"], out=g["bout"], **{"in": g["bin"]},
                                  conns=g["conns"], denied=g["denied"], first=first, bad=g.get("bad", False)))
        with self.lock:
            self.s.tx(work)
        if live:
            self.last["sample"] = time.time()
            with self.lock: self.remote_tool(items, ts)
            self.publish(dict(type="flows", t=ts, items=items))
        return items

    # ---- watches ----
    def vouched(self, app, path):
        """Who answers for this app: apple, store, developer, brew, or '' for nobody."""
        kind = signer(path)[0]
        if kind in ("apple", "store", "developer"): return kind
        if BREWED.search(path): return "brew"
        return "developer" if kind == "unknown" and self.s.q("SELECT 1 FROM who WHERE app=? AND team NOT IN ('', 'none')", app) else ""      # an update moved the file, but its developer is on record

    def routine(self, kind, app, path):
        """Worth a line in the activity log, but not a card."""
        who = self.vouched(app, path)
        if kind != "new-app": return bool(who)
        if who in ("apple", "brew"): return True
        if self.known.base(app) != app: return False      # shares its name with another app, or runs from an odd place
        t = team(path) if who == "developer" else None
        return who == "store" or bool(t and self.s.q("SELECT 1 FROM who WHERE team=? AND app<>? LIMIT 1", t, app))      # the first app of a developer you never had still gets a card

    def simulator(self, ts, app):
        """Apple's own programs in the iOS Simulator share one card. A test starts dozens of them at once."""
        old = (self.s.q("SELECT detail FROM findings WHERE kind='simulator' AND app='iOS Simulator' AND value=''") or [None])[0]; names = set((old["detail"] or "").splitlines()) if old else set(); names.add(self.known.base(app)); n = len(names)
        why = f"The iOS Simulator went online, {n} Apple program{'s' if n > 1 else ''} so far"; detail = "\n".join(sorted(names, key=str.lower))
        self.finding(ts, "simulator", "look", "iOS Simulator", "", "", why, detail=detail); self.s.x("UPDATE findings SET why=?, detail=? WHERE kind='simulator' AND app='iOS Simulator' AND value=''", why, detail)

    def gather(self):
        """Once: separate cards of simulator programs from before this rule go into that one card."""
        if self.s.get("gathered"): return
        for f in self.s.q("SELECT f.id, f.ts, f.app, a.path FROM findings f JOIN apps a USING(app) WHERE f.status='open' AND f.kind IN ('new-app','first-company','first-country') ORDER BY f.id"):
            if simulated(f["path"] or ""): self.simulator(f["ts"], f["app"]); self.s.x("UPDATE findings SET status='part' WHERE id=? AND status='open'", f["id"])
        self.s.set("gathered", int(self.now()))

    def hush(self):
        """Once: cards from before this rule move to the activity log, where their text already is."""
        self.gather()
        if not self.s.get("kin"):          # once: places from before this rule
            with self.lock: self.s.x("""UPDATE remotes SET near=1 WHERE near=0 AND rtt IS NULL AND lat IS NOT NULL AND asn<>0 AND EXISTS(SELECT 1 FROM hosts a JOIN hosts b ON b.host=a.host JOIN remotes r ON r.remote=b.remote
                WHERE a.remote=remotes.remote AND a.host<>'' AND r.asn=remotes.asn AND r.near=1 AND r.rtt IS NOT NULL)"""); self.cache.clear(); self.s.set("kin", int(self.now()))
        if self.s.get("hushed"): return
        for f in self.s.q("SELECT f.id, f.kind, f.app, a.path FROM findings f LEFT JOIN apps a USING(app) WHERE f.status='open' AND f.kind IN ('new-app','first-company','first-country')"):
            if self.routine(f["kind"], f["app"], f["path"] or ""): self.s.x("UPDATE findings SET status='logged' WHERE id=? AND status='open'", f["id"])
        self.s.set("hushed", int(self.now()))

    def combine(self, app, ts):
        """Several signs from one app within a day become one card."""
        name = self.known.base(app); same = lambda f: self.known.base(f["app"]).lower() == name.lower()
        rows = [f for f in self.s.q(f"SELECT * FROM findings WHERE ts>? AND status IN ('open','part') AND kind IN ({','.join('?' * len(SIGNS))}) ORDER BY id", ts - 86400, *SIGNS) if same(f)]
        if len({SIGNS[f["kind"]][0] for f in rows}) < 2: return
        old = (self.s.q("SELECT * FROM findings WHERE kind='combo' AND app=? AND value=''", name) or [None])[0]
        if old and old["status"] == "normal": return      # you said this app is fine, so a new sign gets its own card again
        path = (self.s.q("SELECT path FROM apps WHERE app=?", app) or [{"path": ""}])[0]["path"] or ""
        alone = any(f["level"] == "danger" or f["kind"] in ("tool", "program", "beat") for f in rows) or signer(path)[0] == "none"; level = "danger" if alone else "look"
        did = list(dict.fromkeys(SIGNS[f["kind"]][1].format(f["value"][:1].lower() + f["value"][1:]) for f in rows)); text = ", ".join(did[:-1]) + " and " + did[-1] if len(did) > 1 else did[0]
        why = f"{name}{', a program without a known developer,' if alone else ''} {text}" + (", all within a day" if alone else ""); detail = "\n".join(dict.fromkeys(l for f in rows for l in [f["why"], *(f["detail"] or "").splitlines()] if l))
        if not old: self.finding(ts, "combo", level, name, "", rows[0]["remote"] or "", why, detail=detail)
        elif old["why"] != why or old["status"] != "open": self.s.x("UPDATE findings SET ts=?, last=?, level=?, why=?, detail=?, status='open', notified=0 WHERE id=?", ts, ts, level, why, detail, old["id"]); self.publish(dict(type="finding", level=level, why=why))
        for f in rows: self.s.x("UPDATE findings SET status='part' WHERE id=? AND status='open'", f["id"])

    def _first(self, app, kind, value, ts):
        return self.s.x("INSERT OR IGNORE INTO seen VALUES(?,?,?,?)", app, kind, value, ts).rowcount == 1

    def recheck(self):
        """The malware lists changed: a site that was cleaned up loses its mark."""
        for m in self.s.q("SELECT m.*, r.ip FROM marks m LEFT JOIN remotes r USING(remote)"):
            hit = self.feeds.match(m["ip"] or "", m["host"])
            if not hit or not hit["sure"]: self.s.x("DELETE FROM marks WHERE app=? AND remote=? AND host=?", m["app"], m["remote"], m["host"])

    def finding(self, ts, kind, level, app, value, remote, why, log=None, detail="", again=False):
        """again: a visitor came back. log: a shorter text for the activity log. detail: paths and internal names, one per line, shown folded."""
        c = self.s.x("""INSERT OR IGNORE INTO findings(ts,last,kind,level,app,value,remote,why,detail) VALUES(?,?,?,?,?,?,?,?,?)""",
                     ts, ts, kind, level, app, value, remote, why, detail)
        old = None if c.rowcount == 1 else self.s.q("SELECT status, told FROM findings WHERE kind=? AND app=? AND value=?", kind, app, value)[0]
        if old is None:
            self.s.event("danger" if level == "danger" else kind, log or why, ts)
            self.publish(dict(type="finding", level=level, why=why))
            if kind in SIGNS: self.combine(app, ts)
        elif kind in ONCE or old["status"] == "over" or old["status"] == "done" and ts - old["told"] > 600 or again and old["status"] == "normal" and not own_device(value) and ts - old["told"] > 12 * 3600:      # "Dealt with" means: tell me if it happens again
            self.s.x("UPDATE findings SET ts=?, last=?, level=?, why=?, detail=?, status='open', notified=0 WHERE kind=? AND app=? AND value=?", ts, ts, level, why, detail, kind, app, value)
            self.s.event("danger" if level == "danger" else kind, log or why, ts); self.publish(dict(type="finding", level=level, why=why))
            if kind in SIGNS: self.combine(app, ts)
        else:
            if level == "danger":      # still happening an hour later and nobody has dealt with it: say so again
                self.s.x("UPDATE findings SET notified=0 WHERE kind=? AND app=? AND value=? AND status='open' AND notified=1 AND told<?", kind, app, value, ts - 3600)
            self.s.x("UPDATE findings SET last=? WHERE kind=? AND app=? AND value=?", ts, kind, app, value)

    def watch(self, g, rem, ts):
        app, learning = g["app"], ts < self.s.get("learn_until", 0)
        hit = self.feeds.match(rem["ip"], g.get("host", ""))
        if hit and not hit["sure"]:
            self.finding(ts, "suspect", "look", app, rem["remote"], rem["remote"],
                         f"{app} contacted {rem['remote']}: {hit['what'].lower()} according to {hit['list']}, not confirmed")
        elif hit:
            g["bad"] = True; host = g.get("host", "").lower()
            self.s.x("INSERT INTO marks VALUES(?,?,?,?,?) ON CONFLICT DO UPDATE SET list=excluded.list, last=excluded.last", app, rem["remote"], host if hit["entry"] == g.get("host") else "", hit["list"], ts)
            name = hit["entry"] if hit["entry"] == g.get("host") else rem["remote"]
            verb = "tried to reach" if g["denied"] and not g["conns"] else "contacted"
            self.finding(ts, "malware", "danger", app, name, rem["remote"],      # by site: many sites share one address
                         f"{app} {verb} {name}: {hit['what'].lower()}, listed by {hit['list']}")
        new_app = self.s.x("INSERT OR IGNORE INTO apps VALUES(?,?,?)", app, g.get("path", ""), ts).rowcount == 1
        path = g.get("path", "")
        if not new_app and path and self.where.get(app) != path:      # updates move programs: keep a path that still exists
            self.where[app] = path; old = self.s.q("SELECT path FROM apps WHERE app=?", app)[0]["path"]
            if old != path and not os.path.exists(old or "") and os.path.exists(path): self.s.x("UPDATE apps SET path=? WHERE app=?", path, app)
        if new_app and not learning:
            why = f"{app} went online for the first time. {signer(path)[1]}" + (f" It is not the {self.known.base(app)} you already have: that one is somewhere else or comes from another developer." if self.known.base(app) != app else "")
            if simulated(path): self.simulator(ts, app)
            elif self.routine("new-app", app, path): self.s.event("new-app", f"{app} went online for the first time", ts)
            else: self.finding(ts, "new-app", "look", app, "", rem["remote"], why)
        born = ts if new_app else self.s.q("SELECT first FROM apps WHERE app=?", app)[0]["first"]
        settled = not learning and ts - born > APP_SETTLE
        first = False
        # The country only counts when timing does not contradict it.
        checks = [("company", rem["org"])] + ([("country", rem["cc"])] if rem["cc"] and not rem["near"] else [])
        for kind, value in checks:
            if not value or not self._first(app, kind, value, ts):
                continue
            if kind == "company":
                first = True
            if app in GENERAL or is_browser(path) and signer(path)[0] != "none" or self.known.base(app) in GENERAL and path.startswith(TOOLBOX):
                continue
            if settled:
                where = f" in {rem['city'] or rem['cc']}" if rem["cc"] and not rem["near"] else ""
                why = (f"{app} contacted {value}{where} for the first time" if kind == "company"
                       else f"{app} contacted a new country: {value} ({rem['org'] or rem['remote']})")
                if self.routine("first-" + kind, app, path) or simulated(path): self.s.event("first-" + kind, why, ts)
                else: self.finding(ts, "first-" + kind, "look", app, value, rem["remote"], why)
            elif kind == "company":
                self.s.event("learn", f"{app} uses {value}", ts)
        return first

    def over(self, kind, app, value, why):
        """Something that went wrong is right again by itself."""
        with self.lock:
            if self.s.x("UPDATE findings SET status='over' WHERE kind=? AND app=? AND value=? AND status='open'", kind, app, value).rowcount and why: self.s.event(kind, why)

    def alert(self, kind, level, app, value, why, log=None, detail="", again=False):
        with self.lock:
            self.finding(int(self.now()), kind, level, app, value, "", why, log, detail, again)

    def answer(self, i, status):
        """What the owner decided about a finding: normal (stay quiet), done (dealt with, tell me if it returns) or open again."""
        with self.lock: self.s.x("UPDATE findings SET status=?, told=CASE WHEN ?='open' THEN told ELSE ? END WHERE id=?", status, status, int(self.now()), i)

    def notices(self):
        """What the companion app should show now. Urgent at once, the rest bundled, at most every 4 hours."""
        out, mark = self.waiting_notices(); mark(True)
        return out

    def waiting_notices(self):
        """(messages, mark). mark(True) once they arrived, mark(False) when they did not: then the next look gets them again."""
        t, out, ids, calm = int(self.now()), [], [], []
        with self.lock:
            test = bool(self.s.get("test_alert"))
            if test: out.append(dict(title="Test alert", body="Notifications work. A real one says what happened and what to do.", urgent=True))
            new = [f for f in self.s.q("SELECT id, kind, level, app, why FROM findings WHERE notified=0 AND status='open' ORDER BY id") if f["id"] not in self.sending]
            for f in [f for f in new if f["level"] == "danger"][:3]:
                out.append(dict(title={"remote": "Someone connected to this Mac", "startup": "An unsigned program will start by itself", "maker": "An app lost its developer signature", "protection": "A Mac protection was turned off", "blind": "Mac Watcher cannot see everything",
                                       "door": "An unsigned program opened this Mac to others", "seek": "An unsigned program looks for made-up sites", "wifi": "Your Wi-Fi is less protected than before", "patch": "A malicious package is on this Mac", "keys": "An unknown program can read what you type", "combo": "An unknown program does several unusual things", "way": "Someone may have opened a way into this Mac", "breach": "A site you use leaked passwords", "secrets": "A program opened saved passwords or cookies"}.get(f["kind"]) or f"{f['app']} contacted known malware", body=f["why"] + ". Click to see what to do.", urgent=True)); ids.append(f["id"])
            for f in [f for f in new if f["kind"] == "wifi" and f["level"] != "danger"]:       # only useful while you are still on it
                out.append(dict(title="This Wi-Fi is not safe", body=f["why"] + ". Click to see what to do.", urgent=True)); ids.append(f["id"])
            for f in [f for f in new if f["kind"] == "sitelog"][:3]:       # waiting hours with this would be the silence it warns about
                out.append(dict(title="Phone and iPad site log", body=f["why"] + ". Click to see what to do.", urgent=False)); ids.append(f["id"])
            rest = [f for f in new if f["level"] != "danger" and f["kind"] not in ("wifi", "sitelog")]
            if rest and t - self.s.get("calm_at", 0) > 4 * 3600:
                calm = [f["id"] for f in rest]; out.append(dict(title=f"{len(rest)} new thing{'s' if len(rest) > 1 else ''} to review", body=rest[-1]["why"], urgent=False))
            held = set(ids + calm); self.sending |= held

        def mark(arrived):
            with self.lock:
                try:
                    if arrived:
                        for i in ids + calm: self.s.x("UPDATE findings SET notified=1, told=? WHERE id=?", t, i)
                        if calm: self.s.set("calm_at", t)
                        if test: self.s.set("test_alert", False)
                finally: self.sending -= held
        return out, mark

    def use(self, kind, app, detail="", end=False):
        """Opens or closes one stretch of use of a sensor or of remote control."""
        t = int(self.now())
        with self.lock:
            self.s.x("UPDATE uses SET end=? WHERE kind=? AND app=? AND detail=? AND end IS NULL", t, kind, app, detail)
            if not end:
                self.s.x("INSERT INTO uses(kind,app,detail,start) VALUES(?,?,?,?)", kind, app, detail, t)

    def sensor(self, kind, app, end=False):
        if app == "local.mac-watch.helper":
            return
        name = bundle_name(app)
        self.use(kind, name, end=end)
        if not end:
            last = self.s.q("SELECT start FROM uses WHERE kind=? AND app=? ORDER BY id DESC LIMIT 1 OFFSET 1", kind, name)
            if not last or self.now() - last[0]["start"] > 600:      # an app that blinks on and off is one line, not fifty
                self.s.event("sensor", f"{name} used your {kind}")
