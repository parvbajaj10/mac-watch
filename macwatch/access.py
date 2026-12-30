"""Who may, and who does, use the sensitive parts of this Mac. Read-only."""
import glob, json, os, plistlib, re, shutil, sqlite3, subprocess, time
from . import stopped
from .apps import FRIENDLY, bundle_name, real_path, signer, friendly, is_browser, team
from .engine import TOOLBOX
from .geo import DATA, ROOT

SERVICES = {"Camera": "Camera", "Microphone": "Microphone", "ScreenCapture": "Screen recording", "RemoteDesktop": "Remote control",
            "Accessibility": "Control this Mac", "PostEvent": "Send key presses", "ListenEvent": "Read key presses", "SystemPolicyAllFiles": "Read all files"}
DBS = (os.path.expanduser("~/Library/Application Support/com.apple.TCC/TCC.db"), "/Library/Application Support/com.apple.TCC/TCC.db")
COMPANION_LIST = os.path.join(DATA, "permissions.json")
DOORS = {22: "Remote Login (SSH)", 5900: "Screen Sharing", 3283: "Remote Management", 445: "File Sharing", 5938: "TeamViewer", 7070: "AnyDesk"}
REMOTE = {22, 5900, 3283}                # a connection arriving here is somebody controlling this Mac
SPECIAL = {"sshd-keygen-wrapper": "Remote Login (SSH)", "smbd": "File Sharing", "com.apple.screensharing.agent": "Screen Sharing"}


def client_name(c):
    base = os.path.basename(c)
    if base in SPECIAL:
        return SPECIAL[base]
    return FRIENDLY.get(base, base) if c.startswith("/") else friendly(c)


def allowed():
    """[{service: {client: since}} or None], one for each of macOS's two permission records. None: it could not be read this time."""
    found = []
    for p in DBS:
        out = {}
        try:
            d = sqlite3.connect("file:" + p.replace(" ", "%20") + "?mode=ro", uri=True, timeout=2)
            for service, client, since in d.execute("SELECT service, client, last_modified FROM access WHERE auth_value IN (2,3)"):
                k = service.replace("kTCCService", "")
                if k in SERVICES:
                    out.setdefault(k, {})[client] = since
            d.close(); found.append(out)
        except sqlite3.Error:
            found.append(None)
    if None in found:                    # started at login this program may not read them, but the companion app may
        theirs = by_companion(); found = [a if a is not None else b for a, b in zip(found, theirs)]
    return found


def by_companion(path=COMPANION_LIST, now=None):
    """The same two records, read by Mac Watch.app within the last 5 minutes."""
    try:
        with open(path, encoding="utf-8") as f: d = json.load(f)
        if not -60 < (now or time.time()) - d["at"] < 300 or len(d["records"]) != len(DBS): return [None] * len(DBS)
        found = []
        for r in d["records"]:
            out = None if r is None else {}
            for service, client, since in r or ():
                k = service.replace("kTCCService", "")
                if k in SERVICES: out.setdefault(k, {})[client] = since
            found.append(out)
        return found
    except (OSError, ValueError, KeyError, TypeError, AttributeError): return [None] * len(DBS)


def parse_netstat(text):
    """(open doors, sessions) from 'netstat -an'. A door only this Mac can reach does not count."""
    doors, sessions = set(), []
    for line in text.splitlines():
        p = line.split()
        if len(p) < 6 or not p[0].startswith("tcp"):
            continue
        host, _, port = p[3].rpartition(".")
        if not port.isdigit() or int(port) not in DOORS:
            continue
        if p[5] == "LISTEN" and host not in ("127.0.0.1", "::1"):
            doors.add(int(port))
        elif p[5] == "ESTABLISHED" and int(port) in REMOTE:
            who = p[4].rpartition(".")[0].split("%")[0]
            if who not in ("127.0.0.1", "::1"):
                sessions.append((int(port), who))
    return doors, sorted(set(sessions))


def listening(text):
    """{process id: ports} for every program that accepts connections from other devices, from 'netstat -anvW'."""
    found = {}
    for line in text.splitlines():
        p = line.split()
        if len(p) < 11 or not p[0].startswith("tcp") or p[5] != "LISTEN": continue
        host, _, port = p[3].rpartition("."); pid = p[10].rpartition(":")[2]
        if not port.isdigit() or not pid.isdigit() or host.startswith("127.") or host == "::1" or "%lo" in host: continue
        found.setdefault(int(pid), set()).add(int(port))
    return found


CHANGING = 49152        # from here up macOS hands out ports at random, so the number means nothing

STARTUP = [os.path.expanduser("~/Library/LaunchAgents"), "/Library/LaunchAgents", "/Library/LaunchDaemons"]


# Programs that only run something else. Their own signature says nothing about what really starts.
RUNNERS = {"sh", "bash", "zsh", "dash", "ksh", "csh", "tcsh", "fish", "osascript", "python", "perl", "ruby", "node", "php", "tclsh", "expect", "swift", "java", "deno", "bun",
           "env", "nohup", "nice", "caffeinate", "arch", "sudo", "open", "xargs", "time", "exec", "launchctl"}
INLINE = {"-c", "-e", "-lc", "-ic", "-cl", "--eval", "--command"}
FETCH = {"curl", "wget", "nc", "ncat"}
SEALED = ("/System/", "/usr/bin/", "/usr/sbin/", "/usr/libexec/", "/usr/lib/", "/usr/share/", "/bin/", "/sbin/")     # macOS does not let anyone change these


def startup_items(folders=None):
    """{file: the full command} for everything set to start by itself. Most Mac malware adds itself here to survive a restart."""
    out = {}
    for d in folders or STARTUP:
        for p in glob.glob(os.path.join(d, "*.plist")):
            try:
                with open(p, "rb") as f:
                    x = plistlib.load(f)
                args = [str(a) for a in x.get("ProgramArguments") or []]
                out[p] = [str(x["Program"])] + args[1:] if x.get("Program") else args or ["unknown"]
            except Exception:                       # unreadable or broken: still worth knowing it is there
                out[p] = ["unknown"]
    return out


def runner(program):
    return re.sub(r"[\d.]+$", "", os.path.basename(program)).lower() in RUNNERS


def judge(args):
    """(kind, sentence) about what a startup item really runs, looking past a shell to the script behind it."""
    real = os.path.realpath(args[0])
    if not (runner(args[0]) or runner(real)):
        if os.path.basename(real) in FETCH: return "none", f"It uses {os.path.basename(real)} to fetch something from the internet, which real apps do not do this way."
        return signer(real)
    rest = args[1:]
    for i, a in enumerate(rest):
        flag = a.split("=")[0]
        if flag in INLINE or re.fullmatch(r"-[a-z]*c", a) and os.path.basename(real) != "env":
            return "none", "It runs commands written inside the startup item itself, so no developer vouches for them."
        if a.startswith("-") or re.fullmatch(r"\w+=.*", a): continue
        if runner(a) or os.path.basename(a) in FETCH: return judge([shutil.which(a, path="/usr/bin:/bin:/usr/sbin:/sbin") or a] + rest[i + 1:])
        path = os.path.realpath(os.path.expanduser(a))
        if not os.path.isabs(os.path.expanduser(a)) or not os.path.exists(path): continue
        if path.startswith(SEALED): return "apple", "It runs a script that is part of macOS."
        kind, who = signer(path)
        if kind in ("apple", "store", "developer"): return kind, who
        app = re.match(r"(.+?\.app)/", path)
        if app and intact(app[1]):
            kind, who = signer(app[1])
            if kind in ("apple", "store", "developer"): return kind, f"It runs a script inside {os.path.basename(app[1])[:-4]}. " + who
        return "none", f"It runs the script {path}, which no known developer signed."
    return "none", f"It starts {os.path.basename(args[0])}, which runs other programs, and what it runs could not be checked."


def intact(app):
    """True when nothing inside the app was changed since its developer signed it."""
    try: return subprocess.run(["/usr/bin/codesign", "--verify", "--strict", app], capture_output=True, timeout=60).returncode == 0
    except (OSError, subprocess.TimeoutExpired): return False


def own(path, args):
    """Mac Watcher's own startup items, by exact place and command: a name alone could be borrowed."""
    n = os.path.basename(path)
    return (path in ("/Library/LaunchDaemons/local.mac-watch.snitch.plist", "/Library/LaunchDaemons/local.mac-watch.santa.plist") and args == ["/bin/sh", f"/Library/PrivilegedHelperTools/mac-watch-{n.split('.')[2]}.sh"]
            or path == os.path.expanduser("~/Library/LaunchAgents/local.mac-watch.plist") and args == [os.path.join(ROOT, "mac-watch"), "run"]
            or path == os.path.expanduser("~/Library/LaunchAgents/local.mac-watch.door.plist") and args == [os.path.join(ROOT, "mac-watch"), "door"])


def firewall_state(text):
    """0 is off, 1 is on, 2 is 'block everything', which macOS describes without the word enabled."""
    m = re.search(r"State = (\d)", text or "")
    return m[1] != "0" if m else None


def firewall_on():
    r = subprocess.run(["/usr/libexec/ApplicationFirewall/socketfilterfw", "--getglobalstate"], capture_output=True, text=True, timeout=15)
    return None if r.returncode else firewall_state(r.stdout)


def added(path, args):
    """(what installed it, its developer): 'Santa' for everything inside Santa.app, not four internal names."""
    real = os.path.realpath(args[0]); m = re.match(r"(.+?\.app)/", real)
    who = team(real) if not runner(args[0]) else None
    return (os.path.basename(m[1])[:-4] if m else friendly(os.path.basename(path)[:-6])), who


def plain(path, args):
    """True when a startup item only starts its own program. Options with a place, a command or a setting can turn a good program into a tool."""
    if runner(args[0]) or runner(os.path.realpath(args[0])) or is_browser(os.path.realpath(args[0])) or not all(re.fullmatch(r"-{0,2}[\w.-]+", a) and a not in INLINE for a in args[1:]): return False
    try:
        with open(path, "rb") as f: return not plistlib.load(f).get("EnvironmentVariables")
    except Exception: return False


def services(owner, lines, who):
    n = len(lines); return f"{owner} added {'a' if n == 1 else n} background service{'' if n == 1 else 's'}" + (", " + re.sub(r"^It is (signed by .+?)(?: \(\w{10}\))?\.$", r"\1", who) if who.startswith("It is signed by") else f". {who}" if who else "")


class Access:
    def __init__(self, engine):
        self.e, self.permissions, self.doors, self.sessions, self.firewall = engine, {}, set(), [], None; self.openers, self.failed = [], set()

    def check_permissions(self):
        s, found = self.e.s, allowed(); self.firewall = firewall_on(); stopped.follow(self.e); read = {i for i, r in enumerate(found) if r is not None}
        if not read:
            self.permissions = None; return
        now = {}
        for r in found:
            for k, v in (r or {}).items(): now.setdefault(k, {}).update(v)
        if len(read) == len(found) or not self.permissions: self.permissions = {SERVICES[k]: sorted(({"app": client_name(c), "since": t} for c, t in v.items()), key=lambda a: a["app"].lower()) for k, v in now.items()}
        items = lambda r: {f"{k}|{c}" for k, v in (r or {}).items() for c in v}
        known = s.get("permissions"); had = set(s.get("permission_records") or (range(len(found)) if known is not None else ()))      # the first look at each record is its baseline
        flat = sorted(items(now) | (set() if len(read) == len(found) else set(known or ())))                                          # an unread record proves nothing about what it holds
        if known is not None:
            for item in set().union(*(items(found[i]) for i in read & had)) - set(known):
                k, _, c = item.partition("|")
                name = client_name(c)
                self.e.alert("permission", "look", name, SERVICES[k], f"{name} was given a new permission: {SERVICES[k].lower()}", detail=c if c != name else "")
        if flat != known: s.set("permissions", flat)
        if had | read != set(s.get("permission_records") or ()): s.set("permission_records", sorted(had | read))

    def check_startup(self):
        now, known = startup_items(), self.e.s.get("startup"); stored = known
        if known and any(isinstance(v, str) for v in known.values()):      # written by an older version, which kept only the first three words
            known = {p: now[p] if p in now and v in (" ".join(now[p][:3]), now[p][0]) else v for p, v in known.items()}
        if known is not None:
            devs = self.e.s.get("developers")
            if devs is None: devs = {t: 0 for p, args in known.items() if not isinstance(args, str) for t in [added(p, args)[1]] if t}; self.tidy()
            before, groups, t = dict(devs), {}, int(self.e.now())
            for p, args in now.items():
                if known.get(p) == args or own(p, args): continue
                kind, who = judge(args); owner, maker = added(p, args); name, line = os.path.basename(p)[:-6], f"{os.path.basename(p)[:-6]}: {' '.join(args)[:400]}"
                if kind == "none":                     # nobody vouches for it: always a card of its own
                    self.e.alert("startup", "danger", name, " ".join(args)[:400], f"{name} {'changed what it starts' if p in known else 'was set to start by itself'}. {who}", detail=line); continue
                old = maker and maker != "none" and t - before.get(maker, t) > 7 * 86400
                groups.setdefault((owner, maker or "", bool(old and kind in ("store", "developer") and plain(p, args))), (who, []))[1].append(line)
                if maker and maker != "none": devs.setdefault(maker, t)
            for (owner, maker, quiet), (who, lines) in groups.items():
                if quiet: self.e.s.event("service", services(owner, lines, "")); continue      # a developer you have had for over a week: worth a line, not a card
                old = self.e.s.q("SELECT detail FROM findings WHERE kind='startup' AND app=? AND value=? AND status='open'", owner, maker)
                lines = sorted(set(lines) | set((old[0]["detail"] or "").splitlines() if old else []))
                self.e.alert("startup", "look", owner, maker, services(owner, lines, who), log=services(owner, lines, ""), detail="\n".join(lines))
            if devs != before or self.e.s.get("developers") is None: self.e.s.set("developers", devs)
        if now != stored:
            self.e.s.set("startup", now)

    def tidy(self):
        """Once: findings and log lines from older versions, which had one card per service and internal names."""
        s, groups = self.e.s, {}
        for f in s.q("SELECT * FROM findings WHERE kind='startup' AND level='look' AND detail='' ORDER BY id"):
            m = re.match(r"/.+?\.app/", f["value"]); prog = re.split(r" -", f["value"])[0]
            groups.setdefault((os.path.basename(m[0][:-1])[:-4] if m else friendly(f["app"]), team(prog) or "", f["status"]), []).append((f, signer(prog)[1]))
        for (owner, maker, status), rows in groups.items():
            lines = [f"{f['app']}: {f['value']}" for f, _ in rows]; keep = rows[0][0]
            ev = [r["id"] for f, _ in rows for r in s.q("SELECT id FROM events WHERE kind='startup' AND text=?", f["why"])]
            for f, _ in rows[1:]: s.x("DELETE FROM findings WHERE id=?", f["id"])
            s.x("UPDATE OR IGNORE findings SET app=?, value=?, why=?, detail=? WHERE id=?", owner, maker, services(owner, lines, rows[0][1]), "\n".join(lines), keep["id"])
            for i in ev[1:]: s.x("DELETE FROM events WHERE id=?", i)
            if ev: s.x("UPDATE events SET text=? WHERE id=?", services(owner, lines, ""), ev[0])
        for f in s.q("SELECT * FROM findings WHERE kind='permission' AND detail='' AND app LIKE '%.%.%'"):
            name = friendly(f["app"])
            if name == f["app"]: continue
            why = f["why"].replace(f["app"], name); s.x("UPDATE OR IGNORE findings SET app=?, why=?, detail=? WHERE id=?", name, why, f["app"], f["id"]); s.x("UPDATE events SET text=? WHERE kind='permission' AND text=?", why, f["why"])

    def check_sessions(self):
        r = subprocess.run(["/usr/sbin/netstat", "-anvW", "-p", "tcp"], capture_output=True, text=True, errors="replace", timeout=15)
        self.doors, now = parse_netstat(r.stdout)
        if r.returncode == 0: self.check_doors(listening(r.stdout))
        for port, who in now:
            if (port, who) not in self.sessions:
                self.e.use("remote", DOORS[port], who)
                self.e.alert("remote", "danger", DOORS[port], who, f"{who} connected to this Mac through {DOORS[port]}", again=True)
        for port, who in self.sessions:
            if (port, who) not in now:
                self.e.use("remote", DOORS[port], who, end=True)
        self.sessions = now

    def check_doors(self, found, where=real_path):
        """A program that starts to accept connections from other devices. Programs that stop and start again are not news."""
        s, now, rows = self.e.s, int(self.e.now()), {}
        for pid, ports in found.items():
            path = where(pid) or ("/sbin/launchd" if pid == 1 else "")
            if not path or "/CoreSimulator/" in path: continue
            fixed = sorted(p for p in ports if p < CHANGING)
            if path == "/sbin/launchd":            # macOS opens these for a service that starts when somebody connects
                for p in fixed: rows[f"macOS|{p}"] = (DOORS.get(p, "A macOS service"), path, [p])
                continue
            app = self.e.known.name(path)
            if runner(path):                       # python or node says nothing: every port is another script
                tool = app if app == os.path.basename(path) else f"{os.path.basename(path)} ({app})"
                for p in fixed or [0]: rows[f"{path}|{p}"] = (tool, path, [p] if p else [])
            elif fixed or not path.startswith(SEALED):
                rows[app] = (app, path, sorted(set(fixed) | set(rows.get(app, ((), (), ()))[2])))
        known = s.get("openers"); seen = dict(known or {})
        for key, (app, path, ports) in rows.items():
            if known is not None and now - seen.get(key, 0) > 30 * 86400:
                kind, who = signer(path); script = runner(path)
                if script: kind, who = "script", "It runs a script, so what matters is which one."
                on = f"on port {', '.join(map(str, ports))}" if ports else "on a changing port"
                self.e.alert("door", "danger" if kind == "none" and not path.startswith(TOOLBOX) else "look", app, key,
                             f"{app} now accepts connections from other devices, {on}. {who}" + (" The macOS firewall is off." if self.firewall is False else ""))
            if now - seen.get(key, 0) > 86400: seen[key] = now
        if known is None or seen != known: s.set("openers", seen)
        self.openers = sorted((dict(app=a, ports=", ".join(map(str, p)) or "changing") for a, _, p in rows.values()), key=lambda r: r["app"].lower())

    def round(self, n):
        """One round of checks. A check that fails must not take the others with it, and must not fail in silence."""
        g = self.e.guard
        for f in [self.check_sessions, self.e.wifi.check, self.e.away.tick, g.check_router] + ([self.check_startup, self.e.extra.check_keys, self.e.extra.check_ways] if n % 2 == 0 else []) + ([self.check_permissions, g.check, g.check_powers, g.makers, self.e.extra.check_uploads, self.e.extra.check_reading] if n % 30 == 0 else [self.check_permissions] if self.permissions is None else []):      # right after login the companion app may still be starting
            try: f(); self.failed.discard(f.__qualname__)
            except Exception as x: self.failed.add(f.__qualname__); print("access:", f.__qualname__, type(x).__name__, x, flush=True)
        if not self.failed: self.e.check.beat("access")
        return not self.failed

    def run(self, stop):
        n = 0
        while not stop.is_set(): self.round(n); n += 1; stop.wait(10)

    def view(self):
        s = self.e.s
        from .addons import KNOCK, PROGRAMS
        return dict(**self.e.guard.view(), knock=dict(s.get("knock_view") or {}, at=s.get("knock_at"), failed=self.e.knock_fails >= 3, here=os.path.exists(KNOCK)),
                    santa=dict(here=os.path.exists(PROGRAMS), programs=s.q("SELECT path, url<>'' downloaded, blocked, last FROM programs ORDER BY last DESC LIMIT 1000")), incoming=s.q("SELECT app, ip, host, n, last FROM incoming ORDER BY last DESC LIMIT 1000"), now=s.q("SELECT kind, app, detail, start FROM uses WHERE end IS NULL ORDER BY start DESC"),
                    recent=s.q("SELECT kind, app, detail, COUNT(*) n, MAX(start) last, SUM(COALESCE(end,start)-start) secs FROM uses WHERE start>=? GROUP BY kind, app, detail ORDER BY last DESC LIMIT 500", int(time.time()) - 7 * 86400),
                    doors=[DOORS[p] for p in sorted(self.doors)], firewall=self.firewall, permissions=self.permissions, openers=self.openers, typing=self.e.extra.typing, keys=getattr(self.e.extra, "keys", []), ssh=22 in self.doors, reading=getattr(self.e.extra, "reading", None), reads=[dict(app=self.e.known.name(r["path"]), owner=r["owner"], kind=r["kind"], n=r["n"], last=r["last"]) for r in s.q("SELECT * FROM reads WHERE kind<>'keychain' ORDER BY last DESC LIMIT 1000")] if getattr(self.e, "known", None) else [], breaches=self.e.breaches.view() if getattr(self.e, "breaches", None) else None, backup=self.e.extra.backup, wifi=self.e.wifi.view())
