"""Five quiet checks: is there a backup, does an app send far more than it ever does, who can read what you type, did somebody open a way into this Mac,
and a fresh list of locations every month."""
import ctypes, glob, gzip, hashlib, os, re, shutil, subprocess, sys, time, urllib.error, urllib.request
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


# ---- ways in ----
def lines(path):
    """What counts in a settings file: no comments, no empty lines. [] when there is no such file, None when it cannot be read."""
    try:
        with open(path, errors="replace") as f: return [" ".join(l.split()) for l in f.read(1_000_000).splitlines() if l.strip() and not l.strip().startswith("#")]
    except (FileNotFoundError, NotADirectoryError): return []
    except OSError: return None


def ways(home=os.path.expanduser("~"), etc="/etc"):
    """{what: {id: words}}: everything that lets somebody in or hands out admin rights without a program of its own running. Of a key only its fingerprint is kept."""
    out, keys = {}, {}
    for name in ("authorized_keys", "authorized_keys2"):
        got = lines(os.path.join(home, ".ssh", name))
        if got is None: keys = None; break
        for l in got:
            m = re.search(r"(?:^|\s)((?:sk-)?(?:ssh|ecdsa)-[\w@.-]+)\s+([A-Za-z0-9+/=]+)\s*(.*)$", l)
            if m: keys[hashlib.sha256((l[:m.start()] + m[2]).encode()).hexdigest()[:16]] = (m[3].strip() or "a key without a name")[:80]
    if keys is not None: out["SSH key"] = keys
    def add(what, files):
        got = [(f, lines(f)) for f in files]
        if all(l is not None for _, l in got): out[what] = {f"{os.path.basename(f)}: {x}"[:300]: f"{os.path.basename(f)}: {x}"[:300] for f, l in got for x in l}
    add("Hosts file", [f"{etc}/hosts"]); add("SSH settings", [f"{etc}/ssh/sshd_config", *sorted(glob.glob(f"{etc}/ssh/sshd_config.d/*")), f"{home}/.ssh/rc"]); add("Password check for sudo", [f"{etc}/pam.d/sudo", f"{etc}/pam.d/sudo_local"])
    try:      # their content is for admins only, but a new or changed file shows
        files = [f"{etc}/sudoers", *(f"{etc}/sudoers.d/{n}" for n in sorted(os.listdir(f"{etc}/sudoers.d")))]; st = {f: os.stat(f) for f in files}
        out["Admin rights"] = {f"{f}|{s.st_size}|{int(s.st_mtime)}": f for f, s in st.items()}
    except OSError: pass
    return out


def build(): return (output("/usr/sbin/sysctl", "-n", "kern.osversion") or "").strip()
LOCAL = re.compile(r"^hosts: (?:127\.|0\.0\.0\.0|::1|::|fe80|255\.255|10\.|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.)")      # this Mac itself, a private network or a practice lab


class Watch:
    def __init__(self, engine): self.e, self.backup, self.typing, self.keys, self.reading, self.asked = engine, None, [], [], None, 0

    def check_ways(self, look=ways, version=build):
        """Malware likes these, because they keep working after it is gone. The first look only writes down what is there."""
        s, now = self.e.s, int(self.e.now()); found, known, os_ = look(), s.get("ways"), version(); had = known or {}
        fresh = bool(known) and bool(os_) and s.get("ways_os") not in (None, os_)      # a macOS update rewrites its own files
        new = {}
        for what, items in found.items():
            old = had.get(what); new[what] = {k: (old or {}).get(k) or [v, now if old is not None else 0] for k, v in items.items()}
            if old is None: continue
            plus, minus = [items[k] for k in items if k not in old], [old[k][0] for k in old if k not in items]
            if not plus:
                if minus: s.event("way", f"{what}: {len(minus)} {'entry was' if len(minus) == 1 else 'entries were'} removed")
                continue
            if fresh and what in ("SSH settings", "Password check for sudo", "Admin rights"): s.event("way", f"{what}: changed by the macOS update"); continue
            self.say(what, plus, [os.path.basename(m) for m in minus])
        new = {**{k: v for k, v in had.items() if k not in new}, **new}      # what could not be read just now proves nothing
        if new != known: s.set("ways", new)
        if os_ and s.get("ways_os") != os_: s.set("ways_os", os_)
        self.keys = [dict(name=v[0], since=v[1]) for v in new.get("SSH key", {}).values()]

    def check_reading(self, look=lambda: output("/usr/local/bin/santactl", "status", timeout=20)):
        """Is Santa still watching the files with saved passwords and cookies? Once an hour. If it was and now is not, that must not go unseen."""
        s, now = self.e.s, int(self.e.now())
        if now - self.asked < 3600: return
        self.asked = now; m = re.search(r"Watch Items\s*\n\s*Enabled\s*\|\s*(Yes|No)", look() or "")
        if not m: self.reading = None; return
        on = m[1] == "Yes"; was = s.get("reading"); self.reading = on
        if on: s.set("reading", True); self.e.over("lost", "Santa", "reading", "Santa watches saved passwords and cookies again")
        elif was: self.e.alert("lost", "look", "Santa", "reading", "Santa no longer watches who opens saved passwords and cookies")

    def say(self, what, plus, gone):
        n, on = len(plus), 22 in getattr(getattr(self.e, "access", None), "doors", ()); level, value = "look", hashlib.sha256("\n".join(sorted(plus)).encode()).hexdigest()[:12]
        if what == "SSH key":
            level, why = "danger", (f"A new key may log in to this Mac over SSH: {plus[0]}" if n == 1 else f"{n} new keys may log in to this Mac over SSH") + (". SSH is on right now" if on else ". SSH is off right now, so it works only once somebody turns it on")
        elif what == "Hosts file":
            if all(LOCAL.match(l) for l in plus) and not any("apple.com" in l.lower() for l in plus): return self.e.s.event("way", f"Hosts file: {n} local {'entry' if n == 1 else 'entries'} added")      # only names for this Mac itself, or sites that are blocked
            why = f"The hosts file has {n} new {'entry' if n == 1 else 'entries'}. " + ("It can stop this Mac from reaching Apple" if any("apple.com" in l.lower() for l in plus) else "It can send the name of a website to another computer")
        elif what == "Admin rights":
            added_ = [p for p in plus if os.path.basename(p) not in gone]; level = "danger" if added_ else "look"
            why = f"A new file hands out admin rights on this Mac: {os.path.basename(added_[0])}" if added_ else f"The rules for who gets admin rights were changed: {', '.join(os.path.basename(p) for p in plus)}"
        else: why = {"SSH settings": "The settings for logging in over SSH were changed", "Password check for sudo": "The way this Mac checks your password for admin commands was changed"}[what]
        self.e.alert("way", level, what, value, why, detail="\n".join(plus[:20]))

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
