"""Four quiet checks: is there a backup, does an app send far more than it ever does, who can read what you type, and a fresh list of locations every month."""
import ctypes, gzip, os, re, shutil, subprocess, sys, time, urllib.error, urllib.request
from datetime import datetime
from .apps import is_browser, signer
from .access import INLINE, runner
from .engine import GENERAL, TOOLBOX
from .explain import size
from . import geo as G

DAY, MONTHLY = 86400, "https://download.db-ip.com/free/dbip-{}-lite-{}.csv.gz"
STALE = 10 * DAY           # without a backup for this long, you hear about it
MUCH, TIMES, PAST = 25_000_000, 3, 14      # on 20 days of real history: no false alarm


# ---- backup ----
def disks(text):
    """Names of the Time Machine disks, [] for none, None when it could not be read."""
    names = [n.strip() for n in re.findall(r"^Name\s*:\s*(.+)$", text or "", re.M)]
    return names or ([] if "No destinations" in (text or "") else None)


def ended(text):
    """When the last finished backup in macOS's log was, or 0. Its own record may only be read with Full Disk Access."""
    t = 0
    for m in re.finditer(r"^(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d).*?(?:completed backup|backup completed|backup succeeded)", text or "", re.M | re.I):
        t = max(t, int(datetime.strptime(m[1], "%Y-%m-%d %H:%M:%S").timestamp()))
    return t


def output(*cmd, timeout=60):
    try: r = subprocess.run(cmd, capture_output=True, text=True, errors="replace", timeout=timeout, stdin=subprocess.DEVNULL)
    except (OSError, subprocess.TimeoutExpired): return None
    return r.stdout + r.stderr


# ---- keyboard ----
class Tap(ctypes.Structure):
    _fields_ = [("id", ctypes.c_uint32), ("point", ctypes.c_uint32), ("options", ctypes.c_uint32), ("events", ctypes.c_uint64), ("pid", ctypes.c_int32), ("target", ctypes.c_int32),
                ("on", ctypes.c_bool), ("a", ctypes.c_float), ("b", ctypes.c_float), ("c", ctypes.c_float)]


def listeners():
    """Programs that see every key press right now, from macOS's own list. None when it could not be read."""
    from .apps import real_path
    try: cg = ctypes.CDLL("/System/Library/Frameworks/CoreGraphics.framework/CoreGraphics")
    except OSError: return None
    n = ctypes.c_uint32()
    if cg.CGGetEventTapList(0, None, ctypes.byref(n)): return None
    room = n.value + 16; taps = (Tap * room)()
    if cg.CGGetEventTapList(room, taps, ctypes.byref(n)): return None
    return {(p, script(t.pid) if runner(p) else "") for t in taps[:min(n.value, room)] if t.on and t.events & (1 << 10 | 1 << 11) for p in [real_path(t.pid)] if p}


def script(pid, look=output):
    """Which script a shell or Python runs. Only its file, never what was typed after it."""
    for p in (look("/bin/ps", "-ww", "-o", "args=", "-p", str(pid)) or "").split()[1:]:
        if p in INLINE: break
        if not p.startswith("-"): return p
    return "something typed in directly"


class Watch:
    def __init__(self, engine): self.e, self.backup, self.typing = engine, None, []

    def check_backup(self, look=output):
        s, now = self.e.s, int(self.e.now()); found = disks(look("/usr/bin/tmutil", "destinationinfo"))
        if found is None: return
        if not found:
            if s.q("SELECT 1 FROM findings WHERE kind='backup' AND value='none' AND status='normal'"): self.backup = dict(name="Backup", ok=None, text="Not with Time Machine. You marked that as expected"); return
            self.backup = dict(name="Backup", ok=False, text="None. If this Mac breaks, is stolen or locked by ransomware, what is only on it is gone. Set one up in System Settings, General, Time Machine")
            return self.e.alert("backup", "look", "Time Machine", "none", "This Mac has no Time Machine backup")
        self.e.over("backup", "Time Machine", "none", f"Time Machine now backs up to {found[0]}")
        if now - (s.get("backup_look") or 0) > DAY - 1800:
            hours = min(max((now - (s.get("backup_look") or 0)) // 3600 + 2, 26), 240); t = ended(look("/usr/bin/log", "show", "--last", f"{hours}h", "--style", "compact", "--predicate", 'subsystem == "com.apple.TimeMachine" AND eventMessage CONTAINS[c] "backup"', timeout=300)); s.set("backup_look", now)
            if t > (s.get("backup_at") or 0): s.set("backup_at", t)
        at = s.get("backup_at"); days = (now - at) // DAY if at else None
        self.backup = dict(name="Backup", ok=None if days is None else days * DAY < STALE, text=f"Time Machine is on, to {found[0]}. " + ("The last one was not seen yet" if days is None else "The last one finished today" if days == 0 else f"The last one finished {days} day{'s' if days > 1 else ''} ago"))
        if days is not None and days * DAY >= STALE: self.e.alert("backup", "look", "Time Machine", "old", f"The last Time Machine backup is {days} days old. Is the disk connected?")
        elif days is not None: self.e.over("backup", "Time Machine", "old", "Time Machine finished a backup again")

    def check_uploads(self):
        """An app that sends far more today than on any recent day."""
        s, now = self.e.s, int(self.e.now()); day = lambda t: int(datetime.fromtimestamp(t).replace(hour=0, minute=0, second=0, microsecond=0).timestamp()); today = day(now); start = day(today - PAST * DAY + DAY // 2)
        first = s.q("SELECT MIN(minute) t FROM flows")[0]["t"]
        if not first or today - first < 7 * DAY: return      # too little history to know what is normal
        # Company and country are empty for devices in your own home, and those do not count.
        sent = s.q("SELECT f.app, SUM(f.bout) o FROM flows f JOIN remotes r USING(remote) WHERE f.minute>=? AND (r.org<>'' OR r.cc<>'') GROUP BY f.app HAVING o>?", today, MUCH)
        for r in sent:
            app = r["app"]; path = (s.q("SELECT path FROM apps WHERE app=?", app) or [{"path": ""}])[0]["path"] or ""; base = self.e.known.base(app)
            if base in GENERAL or is_browser(path) or path.startswith(TOOLBOX) or s.q("SELECT 1 FROM findings WHERE kind='upload' AND app=? AND value=?", app, str(today)): continue
            top = s.q("SELECT MAX(o) m FROM (SELECT SUM(f.bout) o FROM flows f JOIN remotes r USING(remote) WHERE f.app=? AND f.minute>=? AND f.minute<? AND (r.org<>'' OR r.cc<>'') GROUP BY date(f.minute,'unixepoch','localtime'))", app, start, today)[0]["m"] or 0
            if r["o"] <= TIMES * max(top, 1_000_000): continue
            to = s.q("SELECT r.org FROM flows f JOIN remotes r USING(remote) WHERE f.app=? AND f.minute>=? AND r.org<>'' GROUP BY r.org ORDER BY SUM(f.bout) DESC LIMIT 1", app, today)
            self.e.alert("upload", "look", app, str(today), f"{app} sent {size(r['o'])} today" + (f", mostly to {to[0]['org']}" if to else "") + (f". Its busiest day in the last two weeks was {size(top)}" if top else ". It sent nothing in the last two weeks"))

    def check_keys(self, look=listeners):
        """Quiet about signed apps for the first three days, because many only listen now and then."""
        found = look()
        if found is None: return
        s, now = self.e.s, int(self.e.now()); known = s.get("typing"); new = dict(known or {"": now}); rows = []
        for path, file in sorted(found):
            kind, who = signer(path); app = self.e.known.name(path)
            if file: kind, who, app = "script", "It runs a script, so what matters is which one.", f"{app} running {os.path.basename(file)}"      # Apple signed Python, not what it runs
            if kind == "apple": continue
            rows.append(app)
            if app in new: continue
            new[app] = now; bad = kind == "script" or kind == "none" and not path.startswith(TOOLBOX)
            if bad or now - new[""] > 3 * DAY: self.e.alert("keys", "danger" if bad else "look", app, app, f"{app} can now read everything you type. {who}", detail=file or path)
        self.typing = sorted(set(rows), key=str.lower)
        if new != known: s.set("typing", new)

    # ---- locations ----
    def renew(self, now=None, get=urllib.request.urlopen, build=None):
        """Once a month, about 92 MB. The old list stays in use until the new one is complete."""
        s, month, raw = self.e.s, time.strftime("%Y-%m", time.localtime(now or time.time())), os.path.join(G.DATA, "raw")
        os.makedirs(raw, exist_ok=True); old = lambda n: os.path.join(raw, n + ".csv.gz")
        have = s.get("geo_month") or (time.strftime("%Y-%m", time.localtime(os.path.getmtime(old("city")))) if os.path.exists(old("city")) else "")
        if have >= month: return False
        for n in ("asn", "city"):            # the small one first: early in the month neither is there yet
            part = os.path.join(raw, n + ".part")
            try:
                with get(urllib.request.Request(MONTHLY.format(n, month), headers={"User-Agent": "location-list/1.0"}), timeout=60) as r, open(part, "wb") as f: shutil.copyfileobj(r, f, 1 << 20)
            except urllib.error.HTTPError as x:
                if x.code == 404: return False
                raise
            with gzip.open(part) as f:
                while f.read(1 << 22): pass          # a cut off download fails here
            if os.path.exists(old(n)) and os.path.getsize(part) < .7 * os.path.getsize(old(n)): raise ValueError(f"The new {n} list looks incomplete, kept the old one")
        if build: build()
        else:
            r = subprocess.run(["/usr/bin/nice", "-n", "15", sys.executable, "-m", "macwatch.geo", "new"], cwd=G.ROOT, capture_output=True, text=True, timeout=1800)
            if r.returncode: raise RuntimeError(r.stderr.strip()[-300:])
        self.e.moved(G.Geo()); s.set("geo_month", month); s.event("learn", "The list of locations is up to date for this month"); return True

    def run(self, stop):
        n = 0
        while not stop.wait(30 if n == 0 else 3600):
            for job in [self.check_backup] + ([self.renew] if n % 12 == 1 else []):      # the search in macOS's log takes a while, so nothing else waits for it here
                try: job()
                except Exception as x: print("watch:", job.__name__, type(x).__name__, x, file=sys.stderr, flush=True)
            n += 1
