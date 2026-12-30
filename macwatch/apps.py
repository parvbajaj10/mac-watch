"""Turns a process id into the app a person would recognise."""
import ctypes, glob, os, plistlib, re, subprocess, threading, time

try:
    _resp = ctypes.CDLL(None).responsibility_get_pid_responsible_for_pid
    _resp.argtypes, _resp.restype = [ctypes.c_int], ctypes.c_int
except AttributeError:
    _resp = None

def real_path(pid):
    """The program file behind a process. A process can rename itself, this cannot be faked that way."""
    buf = ctypes.create_string_buffer(4096)
    try:
        return buf.value.decode("utf-8", "replace") if ctypes.CDLL(None).proc_pidpath(pid, buf, 4096) > 0 else ""
    except AttributeError:
        return ""


def owner(pid):
    """The account a process runs as, or -1."""
    try: return int(subprocess.run(["/bin/ps", "-o", "uid=", "-p", str(pid)], capture_output=True, text=True, timeout=5).stdout)
    except (OSError, ValueError, subprocess.TimeoutExpired): return -1


FRIENDLY = {"apsd": "Apple Push", "mDNSResponder": "DNS lookups", "nsurlsessiond": "macOS downloads",
            "rapportd": "Apple device link", "trustd": "Certificate checks", "cloudd": "iCloud", "timed": "Clock sync",
            "identityservicesd": "iMessage and FaceTime", "softwareupdated": "Software Update"}


def app_name(path):
    """Outermost .app wins, so helpers count as their app. Otherwise the program's own name."""
    m = re.search(r"/([^/]+)\.app(/|$)", path)
    if m:
        return m.group(1)
    base = os.path.basename(path) or path
    if re.fullmatch(r"v?\d+(\.\d+)+", base):      # tools installed as .../claude/versions/2.1.0
        parts = [p for p in path.split("/")[:-1] if p and p.lower() not in ("versions", "bin", "releases")]
        base = parts[-1] if parts else base
    if base == "com.apple.WebKit.Networking":
        return "WebKit"
    return FRIENDLY.get(base, base)


_bundles, _friendly = {}, {}


def _find(bid):
    if not re.fullmatch(r"[A-Za-z0-9.-]+", bid): return []
    out = subprocess.run(["/usr/bin/mdfind", f"kMDItemCFBundleIdentifier == '{bid}'"], capture_output=True, text=True, timeout=20).stdout
    return [p for p in out.splitlines() if p.startswith("/")]


def bundle_name(bid):
    """'com.apple.weather' to 'Weather', using this Mac's own app index."""
    if bid not in _bundles:
        _bundles[bid] = next((app_name(p) for p in _find(bid) if p.endswith(".app")), bid)
    return _bundles[bid]


def friendly(bid):
    """The app that an internal name such as 'at.obdev.littlesnitch.networkextension' belongs to. A part only gets the name of an
    app when the same developer signed both: anybody can choose an internal name that starts like a famous one."""
    name = bundle_name(bid)
    if name != bid or bid.count(".") < 2: return name
    if bid not in _friendly:
        got, parts = bid, bid.split("."); own = glob.glob(f"/Library/SystemExtensions/*/{bid}.systemextension") + _find(bid)
        who = next((t for t in map(team, own) if t not in (None, "none")), None)
        for n in range(len(parts) - 1, 2, -1) if who else ():
            app = next((p for p in _find(".".join(parts[:n])) if p.endswith(".app") and team(p) == who), None)
            if app: got = app_name(app); break
        _friendly[bid] = got
    return _friendly[bid]


_seals = {}


def seal(path):
    """(developer's team, name on the signature, state). States: ok, none, foreign (nobody Apple knows), broken (changed after signing), unknown."""
    st = os.stat(path); key = (path, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns)
    if key in _seals: return _seals[key]
    run = lambda *a: subprocess.run(["/usr/bin/codesign", *a, path], capture_output=True, text=True, errors="replace", timeout=40)
    try:
        t = run("-dvv").stderr; who = re.findall(r"^Authority=(.+)$", t, re.M); m = re.search(r"^TeamIdentifier=(\w+)$", t, re.M)
        if who:
            # What a signature says about itself proves nothing, so it is checked against Apple's own certificates and the file as it is now.
            code = run("--verify", "--ignore-resources", "-R", "=anchor apple" if who[0] == "Software Signing" else "=anchor apple generic").returncode
            v = (("apple" if who[0] == "Software Signing" else m and m[1]) if code == 0 else None, who[0], {0: "ok", 3: "foreign"}.get(code, "broken"))
        else: v = (None, "", "none" if "not signed at all" in t or "Signature=adhoc" in t else "unknown")
    except (OSError, subprocess.TimeoutExpired): return None, "", "unknown"
    if len(_seals) > 5000: _seals.clear()
    if v[2] != "unknown": _seals[key] = v
    return v


def signer(path):
    """(kind, sentence): who vouches for a program. Kinds: apple, store, developer, none, unknown."""
    if not path.startswith("/") or not os.path.exists(path):
        return "unknown", "Its file could not be checked."
    if path.startswith(SYSTEM): return "apple", "It is part of macOS."
    if not os.access(path, os.R_OK):
        return "unknown", "Its file cannot be read without an admin password, so its signature could not be checked."
    try: _, name, state = seal(path)
    except OSError: return "unknown", "Its file could not be checked."
    if state == "unknown": return "unknown", "Its signature could not be checked."
    if state == "none": return "none", "It is not signed by any known developer, so be careful with it."
    if state == "foreign": return "none", "It is signed with a certificate Apple does not know, so nobody vouches for it. Be careful with it."
    if state == "broken": return "none", "Its signature is broken: the file was changed, or taken out of its app, after its developer signed it. Do not trust it."
    if name == "Software Signing": return "apple", "It is part of macOS."
    if "Mac OS Application Signing" in name: return "store", "It comes from the App Store."
    return "developer", "It is signed by " + re.sub(r"^[^:]+: ", "", name) + "."


def company(path):
    """The developer's name without the team number, or ''."""
    kind, _ = signer(path)
    return re.sub(r"^[^:]+: | \(\w+\)$", "", seal(path)[1]) if kind == "developer" else ""


def team(path):
    """Who made a program, in a form that stays the same through updates: 'apple', a developer's team number, 'none', or None if it could not be read."""
    if not path.startswith("/") or not os.path.exists(path): return None
    if path.startswith(SYSTEM): return "apple"
    try: who, _, state = seal(path)
    except OSError: return None
    return who or (None if state == "unknown" else "none")


_browsers = {}


def is_browser(path):
    """An app that opens web links and says it browses the web: Safari, Chrome, Firefox and the newer ones too."""
    m = re.match(r"(.*?\.app)(/|$)", path or "")
    if not m: return False
    if m[1] not in _browsers:
        try:
            with open(m[1] + "/Contents/Info.plist", "rb") as f: x = plistlib.load(f)
            schemes = {str(s).lower() for u in x.get("CFBundleURLTypes") or [] for s in u.get("CFBundleURLSchemes") or []}
            _browsers[m[1]] = {"http", "https"} <= schemes and "NSUserActivityTypeBrowsingWeb" in (x.get("NSUserActivityTypes") or [])
        except Exception: return False
    return _browsers[m[1]]


SYSTEM = ("/System/", "/usr/bin/", "/usr/sbin/", "/usr/libexec/", "/usr/lib/", "/bin/", "/sbin/")       # macOS does not let anyone change these
TEMP = ("/private/var/folders/", "/var/folders/", "/private/tmp/", "/tmp/", "/private/var/tmp/", "/var/tmp/")


def home_of(path):
    """Where an app lives, the same through updates: the outermost .app, or the program with version numbers left out."""
    m = re.match(r"(.*?\.app)(/|$)", path)
    return re.sub(r"\d+(\.\d+)+(_\d+)?|(?<=/)[0-9a-f]{10,64}(?=/)", "*", m[1] if m else path)


SIMS = "/Library/Developer/CoreSimulator/"          # only an administrator can write here, and Apple's runtimes in it are read-only
def simulated(path, roots=None):
    """One of Apple's own programs inside the iOS Simulator. Little Snitch shortens their path, so the file must really exist in a runtime. Your own apps in a simulator are no part of it."""
    if ".." in path: return False
    if path.startswith(SIMS): return ".simruntime/" in path and "/RuntimeRoot/" in path
    if not path.startswith("iOSSimulator.RuntimeRoot/"): return False
    if roots is None: roots = glob.glob(SIMS + "Volumes/*" + SIMS + "Profiles/Runtimes/*.simruntime/Contents/Resources/RuntimeRoot") + glob.glob(SIMS + "Profiles/Runtimes/*.simruntime/Contents/Resources/RuntimeRoot")
    return any(os.path.isfile(os.path.join(r, path.split("/", 1)[1])) for r in roots)


def place(path):
    """The folder in words, to tell apart two programs with one name."""
    h = os.path.expanduser("~")
    if path.startswith("iOSSimulator."): return "iOS Simulator"
    if path.startswith(SYSTEM): return "macOS"
    if path.startswith(TEMP): return "temporary folder"
    if path.startswith(("/opt/homebrew/", "/usr/local/Cellar/")): return "Homebrew"
    for d in ("Downloads", "Desktop", "Documents", ".nvm"):
        if path.startswith(f"{h}/{d}/"): return d.lstrip(".")
    up = [p for p in os.path.dirname(home_of(path)).split("/") if p and p not in ("*", "bin", "MacOS", "Contents", "versions", "Versions")]
    return up[-1] if up else "/"


class Known:
    """Gives every program its name, and never lets a look-alike share the name of another. Two files are the same app only
    when they sit in the same place, or when the same developer signed both."""
    def __init__(self, store, look=team):
        self.s, self.look, self.names, self.lock = store, look, {}, threading.RLock()
        if not store.q("SELECT 1 FROM who LIMIT 1"):
            makers = store.get("makers") or {}
            for r in store.q("SELECT app, path FROM apps WHERE path LIKE '%/%' ORDER BY first"):
                who = self.maker(r["path"]) or (makers.get(re.sub(r"\d+(\.\d+)+", "*", r["path"])) or [None])[0]
                store.x("INSERT OR IGNORE INTO who VALUES(?,?,?,?)", self.root(r["path"], who), r["app"], r["app"], who)

    def maker(self, path):
        if path.startswith("iOSSimulator."): return "simulator"
        return "apple" if path.startswith(SYSTEM) else self.look(path)

    @staticmethod
    def root(path, who):
        # Temporary folders get a new name every time, so there the developer decides.
        return f"temporary:{who}:{app_name(path)}" if path.startswith(TEMP) else home_of(path)

    def name(self, path, base=None):
        base = base or app_name(path)
        if "/" not in path: return base
        with self.lock:
            if path in self.names: return self.names[path]
            who = self.maker(path) if path.startswith(TEMP) else None
            root = self.root(path, who); had = self.s.q("SELECT app, team FROM who WHERE root=? AND base=?", root, base)
            if had and "*" in root and not path.startswith(SYSTEM):        # another version: still the same developer?
                who = self.maker(path); was = had[0]["team"]
                if who and was is None: self.s.x("UPDATE who SET team=? WHERE root=? AND base=?", who, root, base)
                elif who and who != was: root += "|" + who; had = self.s.q("SELECT app, team FROM who WHERE root=? AND base=?", root, base)
            if had: got = had[0]["app"]
            else:
                who = who or self.maker(path)
                same = self.s.q("SELECT app FROM who WHERE base=? AND team=? LIMIT 1", base, who) if who not in (None, "none") else []
                if same: got = same[0]["app"]
                else:
                    h = os.path.expanduser("~"); full = os.path.dirname(root).replace(h, "~", 1)
                    for got in (base, f"{base} ({place(path)})", f"{base} ({full})"):
                        if not self.s.q("SELECT 1 FROM who WHERE app=? UNION SELECT 1 FROM apps WHERE app=? AND path LIKE '%/%'", got, got): break
                self.s.x("INSERT OR REPLACE INTO who VALUES(?,?,?,?)", root, base, got, who)
            if len(self.names) > 5000: self.names.clear()
            self.names[path] = got
            return got

    def base(self, app):
        r = self.s.q("SELECT base FROM who WHERE app=? LIMIT 1", app) if app.endswith(")") else []
        return r[0]["base"] if r else app


# Shown only when the file really is part of macOS, so malware cannot borrow a description by copying a name.
ABOUT = {"dataaccessd": "Syncs mail, contacts and calendar accounts", "AddressBookSourceSync": "Syncs your contacts", "syspolicyd": "Checks apps with Apple before they open",
         "iCloud": "Syncs your iCloud data", "macOS downloads": "Downloads in the background for macOS and apps", "Apple Push": "Delivers notifications", "DNS lookups": "Turns site names into addresses",
         "mobileassetd": "Downloads extra macOS parts such as voices and dictionaries", "searchpartyd": "Find My", "searchpartyuseragent": "Find My", "findmydeviced": "Find My for this Mac",
         "com.apple.geod": "Maps and place lookups", "com.apple.Safari.SafeBrowsing.Service": "Safari's check for dangerous websites", "parsecd": "Siri and Spotlight suggestions", "parsec-fbf": "Usage feedback for Siri and Spotlight suggestions",
         "appstoreagent": "App Store updates", "IMTransferAgent": "Photos and files in Messages", "networkserviceproxy": "iCloud Private Relay", "storekitagent": "App Store purchases", "Certificate checks": "Checks that secure sites are genuine",
         "adprivacyd": "Apple's advertising privacy service", "photoanalysisd": "Recognises people and scenes in Photos", "itunescloudd": "Syncs your music library", "akd": "Apple Account sign-in", "accountsd": "Keeps track of your signed-in accounts",
         "idleassetsd": "Downloads moving wallpapers and screen savers", "helpd": "Help pages", "Software Update": "Looks for macOS updates", "transparencyd": "Verifies iMessage contact keys", "swcd": "Links websites to their apps",
         "promotedcontentd": "Ads in Apple's own apps", "Clock sync": "Sets the clock", "familycircled": "Family Sharing", "privatecloudcomputed": "Apple Intelligence requests to Apple's servers", "mobileactivationd": "Device activation",
         "locationd": "Works out where this Mac is", "PasswordBreachAgent": "Checks saved passwords against known leaks", "passwordbreachd": "Checks saved passwords against known leaks", "assistantd": "Siri", "tipsd": "Tips",
         "AssetCacheLocatorService": "Looks for a nearby Apple download cache", "Apple device link": "Handoff and other links to your own devices", "iMessage and FaceTime": "Registers this Mac for iMessage and FaceTime",
         "cloudphotod": "Syncs iCloud Photos", "iCloudNotificationAgent": "iCloud account notices", "mstreamd": "Shared photo albums", "Spotlight": "Search, including web suggestions", "kbd": "Keyboard language data", "wifivelocityd": "Wi-Fi diagnostics",
         "rtcreportingd": "Call quality reports for FaceTime", "WebKit": "Web pages shown inside apps", "amsaccountsd": "App Store and media account"}


def about(app, path):
    return ABOUT.get(app, "") if app in ABOUT and signer(path or "")[0] == "apple" else ""


class Procs:
    def __init__(self):
        self.paths, self.at, self.cache, self.parents = {}, 0, {}, {}

    def refresh(self):
        out = subprocess.run(["/bin/ps", "-axo", "pid=,ppid=,comm="], capture_output=True, text=True, errors="replace", timeout=15).stdout
        new = {}; parents = {}
        for line in out.splitlines():
            p = line.split(None, 2)
            if len(p) == 3 and p[0].isdigit() and p[1].isdigit(): new[int(p[0])] = p[2].strip(); parents[int(p[0])] = int(p[1])
        self.parents = parents
        self.cache = {p: v for p, v in self.cache.items() if new.get(p) == self.paths.get(p)}
        self.paths, self.at = new, time.time()

    def chain(self, pid):
        """Which programs started this one, the first of them first: Warp, zsh, npm. macOS's own starter is left out."""
        out, p = [], self.parents.get(pid, 0)
        while p > 1 and len(out) < 8:
            path = self.paths.get(p, ""); name = app_name(path).lstrip("-")
            if name and name != "launchd" and (not out or out[-1] != name): out.append(name)
            p = self.parents.get(p, 0)
        return out[::-1]

    def app(self, pid, short):
        if time.time() - self.at > 20 or (pid not in self.paths and time.time() - self.at > 1):
            self.refresh()
        if pid in self.cache:
            return self.cache[pid]
        seen = self.paths.get(pid)
        path = real_path(pid) or seen
        if not path or not any(os.path.basename(p or "").startswith(short[:12]) or short.startswith(os.path.basename(p or "?")[:12]) for p in (path, seen)):
            return app_name(short), short          # gone or reused already: do not cache a guess
        name = app_name(path)
        if ".xpc/" in path and _resp:              # shared system helpers: ask macOS who they work for
            r = _resp(pid)
            if r > 0 and r != pid and r in self.paths:
                name, path = app_name(self.paths[r]), self.paths[r]
        self.cache[pid] = (name, path)
        return name, path
