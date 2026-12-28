"""Is macOS's own protection on, and did anything new get trusted? Read-only, needs no admin rights and never prompts."""
import glob, json, os, plistlib, re, subprocess, time
from .apps import app_name, team

HOME = os.path.expanduser("~")
KINDS = {"certificate": "Trusted certificate", "system": "System extension", "profile": "Configuration profile", "proxy": "Network proxy",
         "dns": "Custom DNS server", "browser": "Browser extension", "helper": "Helper that can start by itself"}
CHROMIUM = {"Google/Chrome": "Chrome", "Arc/User Data": "Arc", "BraveSoftware/Brave-Browser": "Brave", "Microsoft Edge": "Edge", "Comet": "Comet", "com.openai.atlas/browser-data/host": "Atlas"}


def out(*cmd):
    """The command's output, or None when it failed, so that a failure is never mistaken for 'nothing there'."""
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, errors="replace", timeout=15, stdin=subprocess.DEVNULL)
    except (OSError, subprocess.TimeoutExpired):
        return None
    return r.stdout + r.stderr if r.returncode == 0 or "No Trust Settings" in r.stderr else None


def parse_certs(*texts):
    return None if None in texts else {n: n for t in texts for n in re.findall(r"^Cert \d+: (.+)$", t, re.M)}


def parse_system(text):
    if text is None: return None
    return {m[0]: m[1].strip() for m in re.findall(r"\t(\S+) \([^)]*\)\t([^\t]*)\t\[activated enabled\]", text)}


def parse_profiles(text):
    return None if text is None else {p: p for p in re.findall(r"profileIdentifier: (\S+)", text)}


def parse_proxy(text):
    if text is None: return None
    v = dict(re.findall(r"^\s*(\w+) : (.+)$", text, re.M)); found = {}
    for k in ("HTTP", "HTTPS", "SOCKS"):
        if v.get(k + "Enable") == "1": found[f"{k} {v.get(k + 'Proxy')}:{v.get(k + 'Port')}"] = f"{k} traffic goes through {v.get(k + 'Proxy')}:{v.get(k + 'Port')}"
    if v.get("ProxyAutoConfigEnable") == "1": found["auto " + v.get("ProxyAutoConfigURLString", "")] = "Set by " + v.get("ProxyAutoConfigURLString", "a script")
    return found


def dns():
    names = out("/usr/sbin/networksetup", "-listallnetworkservices")
    if names is None: return None
    found = {}
    for n in names.splitlines()[1:]:
        t = out("/usr/sbin/networksetup", "-getdnsservers", n.lstrip("*"))
        if t is None: return None
        for ip in t.split() if "aren't any" not in t else []: found[f"{n}|{ip}"] = f"{ip} on {n.lstrip('*')}"
    return found


def _chrome_name(folder):
    with open(os.path.join(folder, "manifest.json"), encoding="utf-8") as f: m = json.load(f)
    name = str(m.get("name", ""))
    if name.startswith("__MSG_"):
        with open(os.path.join(folder, "_locales", m.get("default_locale", "en"), "messages.json"), encoding="utf-8-sig") as f: words = {k.lower(): v for k, v in json.load(f).items()}
        name = words[name[6:-2].lower()]["message"]
    return name


def browser(base=None):
    found, base = {}, base or os.path.join(HOME, "Library/Application Support")
    for folder, label in CHROMIUM.items():
        for d in glob.glob(os.path.join(base, folder, "*", "Extensions", "*")):
            i = os.path.basename(d)
            if len(i) != 32: continue
            name = i
            for v in sorted(glob.glob(os.path.join(d, "*")), key=os.path.getmtime, reverse=True)[:1]:
                try: name = _chrome_name(v)
                except (OSError, ValueError, KeyError, TypeError, AttributeError): pass
            found[f"{label}|{i}"] = f"{name} in {label}"
    for p in glob.glob(os.path.join(base, "Firefox/Profiles/*/extensions.json")):
        try:
            with open(p, encoding="utf-8") as f:
                for a in json.load(f)["addons"]:
                    if a.get("type") == "extension" and a.get("location") == "app-profile": found["Firefox|" + a["id"]] = f"{a['defaultLocale']['name']} in Firefox"
        except (OSError, ValueError, KeyError, TypeError): pass
    for point in ("com.apple.Safari.web-extension", "com.apple.Safari.extension"):
        for i in re.findall(r"^[\s+!-]*([\w.-]+)\(", out("/usr/bin/pluginkit", "-m", "-p", point) or "", re.M): found["Safari|" + i] = f"{i} in Safari"
    return found


# What an extension may do, in words. Only what could hurt if it falls into the wrong hands.
POWERS = {"cookies": "read your sign-in cookies", "history": "read your browsing history", "tabs": "see the address of every open tab", "webNavigation": "follow every page you open", "webRequest": "watch the browser's traffic",
          "webRequestBlocking": "change the browser's traffic", "proxy": "send the browser's traffic elsewhere", "debugger": "take full control of pages", "nativeMessaging": "talk to programs on this Mac", "downloads": "manage your downloads",
          "clipboardRead": "read what you copied", "management": "manage your other extensions", "privacy": "change privacy settings", "bookmarks": "read your bookmarks", "desktopCapture": "record your screen", "tabCapture": "record tabs",
          "pageCapture": "save whole pages", "geolocation": "know where you are", "contentSettings": "change what sites may do", "webAuthenticationProxy": "handle your passkeys", "userScripts": "run scripts on pages", "declarativeNetRequest": "block or redirect requests"}
EVERY = {"<all_urls>", "*://*/*", "http://*/*", "https://*/*"}
ALL = "read and change every site you visit"


def powers_of(names, hosts):
    got = {POWERS[n] for n in names if n in POWERS}; hosts = {h for h in list(hosts) + list(names) if isinstance(h, str) and ("://" in h or h == "<all_urls>")}
    if hosts & EVERY: return got | {ALL}
    for h in hosts:
        m = re.match(r"(?:\*|https?|wss?)://(?:\*\.)?([^/:*]+)", h)
        if m and m[1] not in ("localhost", "127.0.0.1"): got.add("read and change " + m[1])
    return got


def powers(base=None):
    """{extension: (label, what it may do)}: what it asks for plus what it was granted later. Safari does not record this."""
    found, base = {}, base or os.path.join(HOME, "Library/Application Support")
    def read(p):
        with open(p, encoding="utf-8-sig") as f: return json.load(f)
    def add(key, name, got): found[key] = (name, found.get(key, ("", set()))[1] | got)
    for folder, label in CHROMIUM.items():
        for d in glob.glob(os.path.join(base, folder, "*", "Extensions", "*")):
            i = os.path.basename(d)
            if len(i) != 32: continue
            for v in sorted(glob.glob(os.path.join(d, "*")), key=os.path.getmtime, reverse=True)[:1]:
                try:
                    m = read(os.path.join(v, "manifest.json")); hosts = list(m.get("host_permissions") or []) + [x for c in m.get("content_scripts") or [] for x in c.get("matches") or []]
                    try: name = _chrome_name(v)
                    except (OSError, ValueError, KeyError, TypeError, AttributeError): name = i
                    add(f"{label}|{i}", f"{name} in {label}", powers_of([n for n in m.get("permissions") or [] if isinstance(n, str)], hosts))
                except (OSError, ValueError, TypeError, AttributeError): continue
        for p in glob.glob(os.path.join(base, folder, "*", "Secure Preferences")) + glob.glob(os.path.join(base, folder, "*", "Preferences")):
            try: rows = read(p)["extensions"]["settings"].items()
            except (OSError, ValueError, KeyError, TypeError, AttributeError): continue
            for i, x in rows:
                a = x.get("active_permissions") if isinstance(x, dict) else None
                if a and f"{label}|{i}" in found: add(f"{label}|{i}", found[f"{label}|{i}"][0], powers_of([n for n in a.get("api") or [] if isinstance(n, str)], (a.get("explicit_host") or []) + (a.get("scriptable_host") or [])))
    for p in glob.glob(os.path.join(base, "Firefox/Profiles/*/extensions.json")):
        try:
            for a in read(p)["addons"]:
                u = a.get("userPermissions") or {}
                if a.get("type") == "extension" and a.get("location") == "app-profile": add("Firefox|" + a["id"], f"{a['defaultLocale']['name']} in Firefox", powers_of(u.get("permissions") or [], u.get("origins") or []))
        except (OSError, ValueError, KeyError, TypeError): pass
    return {k: (name, {g for g in got if not g.startswith("read and change ") or g == ALL} if ALL in got else got) for k, (name, got) in found.items()}


def helpers():
    found = {}
    for root in ("/Applications", os.path.join(HOME, "Applications")):
        for part in ("LoginItems/*.app", "LaunchAgents/*.plist", "LaunchDaemons/*.plist"):
            for p in glob.glob(os.path.join(root, "*.app/Contents/Library", part)):
                found[p] = f"{os.path.splitext(os.path.basename(p))[0]} in {p[len(root) + 1:].split('.app/')[0]}"
    return found


def snapshot():
    return {"certificate": parse_certs(out("/usr/bin/security", "dump-trust-settings", "-d"), out("/usr/bin/security", "dump-trust-settings")),
            "system": parse_system(out("/usr/bin/systemextensionsctl", "list")), "profile": parse_profiles(out("/usr/bin/profiles", "list")),
            "proxy": parse_proxy(out("/usr/sbin/scutil", "--proxy")), "dns": dns(), "browser": browser(), "helper": helpers()}


def protections(firewall):
    rows = []
    def add(name, ok, good, bad): rows.append(dict(name=name, ok=ok, text="Could not be checked" if ok is None else good if ok else bad))
    def says(text, word): return None if text is None else word in text.lower()
    add("System Integrity Protection", says(out("/usr/bin/csrutil", "status"), "status: enabled"), "On. System files cannot be changed", "Off. Any admin program can change system files")
    add("Gatekeeper", says(out("/usr/sbin/spctl", "--status"), "assessments enabled"), "On. Unknown apps are checked before they open", "Off. Any downloaded app can open unchecked")
    add("FileVault", says(out("/usr/bin/fdesetup", "status"), "filevault is on"), "On. The disk is unreadable if this Mac is stolen", "Off. Anyone with the disk can read it")
    add("Firewall", firewall, "On", "Off. Other devices can reach every open service")
    try:
        with open("/Library/Preferences/com.apple.SoftwareUpdate.plist", "rb") as f: u = plistlib.load(f)
        add("Automatic security updates", bool(u.get("CriticalUpdateInstall", True) and u.get("ConfigDataInstall", True)), "On", "Off. Turn it on in Software Update")
    except (OSError, plistlib.InvalidFileException): add("Automatic security updates", None, "", "")
    best = None
    for p in ("/private/var/protected/xprotect/XProtect.bundle", "/Library/Apple/System/Library/CoreServices/XProtect.bundle"):
        try:
            i = os.path.join(p, "Contents/Info.plist")
            with open(i, "rb") as f: best = max(best or (0, ""), (os.path.getmtime(i), str(plistlib.load(f).get("CFBundleShortVersionString"))))
        except (OSError, plistlib.InvalidFileException): continue
    age = int((time.time() - best[0]) / 86400) if best else None
    add("Apple's malware definitions", None if age is None else age <= 60, f"Version {best[1]}, {age} days old" if best else "", f"{age} days old. Check for updates")
    return rows


def router():
    """(router address, its hardware address, this Mac's address), or None when offline."""
    r = out("/sbin/route", "-n", "get", "default") or ""
    ip, card = re.search(r"gateway: ([\d.]+)$", r, re.M), re.search(r"interface: (en\d+)$", r, re.M)
    if not ip or not card: return None                  # offline, or everything goes through a VPN
    hw = re.search(r" at ([0-9a-f:]{11,17}) ", out("/usr/sbin/arp", "-n", ip[1]) or "")
    me = (out("/usr/sbin/ipconfig", "getifaddr", card[1]) or "").strip()
    return (ip[1], hw[1], me) if hw and me else None


class Guard:
    def __init__(self, engine):
        self.e, self.items, self.protect, self.route, self.route_at, self.doubt = engine, {}, [], None, 0, {}; self.powers = []

    def makers(self, look=team):
        """An update keeps its developer. A program that suddenly has a different one was replaced or sold."""
        s = self.e.s; known = s.get("makers"); first, now = known is None, dict(known or {})
        for path in {r["path"] for r in s.q("SELECT path FROM apps UNION SELECT path FROM tools") if r["path"]}:
            try: at = os.path.getmtime(path)
            except OSError: continue
            key = re.sub(r"\d+(\.\d+)+", "*", path)       # tools that keep every version in its own folder
            was = now.get(key)
            if was and was[1] == at: continue             # same file as last time
            who = look(path)
            if who is None: continue
            if was and was[0] != who and self.doubt.get(key) != (who, at):      # may be halfway through an update: believe it only when the next look agrees
                self.doubt[key] = (who, at); continue
            now[key] = [who, at]
            if was and was[0] != "none" and was[0] != who:
                name = app_name(path)
                self.e.alert("maker", "danger" if who == "none" else "look", name, who, f"{name} {'is no longer signed by its developer' if who == 'none' else 'now comes from a different developer'}. Its file changed since the last check")
        if first or now != known: s.set("makers", now)
        devs = s.get("developers")                    # who has made something on this Mac, and since when
        if devs is not None:
            new = {m[0]: 0 if first else int(self.e.now()) for m in now.values() if m[0] != "none" and m[0] not in devs}
            if not s.get("developers_full"): new = dict.fromkeys(new, 0); s.set("developers_full", True)
            if new: s.set("developers", {**devs, **new})

    def check_router(self, now=None, at=None):
        """Only a swap in the middle of a connection counts. Joining another Wi-Fi also gives another router."""
        now, at = now or router(), at or time.time(); was, gap = self.route, at - self.route_at
        self.route, self.route_at = now, at
        if was and now and gap < 45 and was[0] == now[0] and was[2] == now[2] and was[1] != now[1]:
            self.e.alert("router", "look", "Network", now[1], f"The router at {now[0]} was replaced by another device while you were connected")

    def check_powers(self, look=powers):
        """An extension that can suddenly do more. Extensions get sold, and the new owner's update then does the harm."""
        s = self.e.s; known, now = s.get("powers"), look(); keep = dict(known or {})
        for key, (label, got) in now.items():
            was = keep.get(key); new = got - set(was or [])
            if ALL in (was or []): new = {n for n in new if not n.startswith("read and change ")}
            if ALL in new: new = {n for n in new if n == ALL or not n.startswith("read and change ")}
            if known is not None and was is not None and new:
                words = sorted(new, key=lambda n: (n != ALL, n)); more = f" and {len(words) - 4} more" if len(words) > 4 else ""
                self.e.alert("power", "look", label, ", ".join(words)[:400], f"{label} can do more than before. New: {', '.join(words[:4])}{more}")
            keep[key] = sorted(got)
        if known is None or keep != known: s.set("powers", keep)
        self.powers = sorted((dict(name=label, can=", ".join(sorted(got, key=lambda n: (n != ALL, n)))) for label, got in now.values() if got), key=lambda r: r["name"].lower())

    def check(self, now=None, protect=None):
        s = self.e.s
        for kind, found in (now or snapshot()).items():
            if found is None: continue                       # could not look: keep what is known
            known = s.get("trust:" + kind); fresh = set()
            if kind == "browser":                            # a browser that was not watched before is a baseline, not 20 findings
                had = set(s.get("browsers") or (["Chrome", "Arc", "Brave", "Edge", "Firefox", "Safari"] if known is not None else [])); fresh = {i.split("|")[0] for i in found} - had
                if fresh or s.get("browsers") is None: s.set("browsers", sorted(had | fresh))
            if known is not None:
                for i, label in found.items():
                    if i not in known and i.split("|")[0] not in fresh: self.e.alert("trust", "look", label, KINDS[kind], f"New {KINDS[kind][0].lower() + KINDS[kind][1:]}: {label}")
            if known is None or set(known) != set(found): s.set("trust:" + kind, sorted(found))
            self.items[kind] = sorted(found.values(), key=str.lower)
        self.protect = protections(self.e.access.firewall) if protect is None else protect
        before, state = s.get("protections") or {}, {}
        for p in self.protect:
            state[p["name"]] = before.get(p["name"]) if p["ok"] is None else p["ok"]
            if before.get(p["name"]) is True and p["ok"] is False:
                why = f"{p['name']} is no longer {'up to date' if 'definitions' in p['name'] else 'on'}. {p['text']}"
                self.e.alert("protection", "look" if "definitions" in p["name"] else "danger", "macOS", p["name"], why)
            elif before.get(p["name"]) is False and p["ok"]: self.e.over("protection", "macOS", p["name"], f"{p['name']} is {'up to date' if 'definitions' in p['name'] else 'on'} again")
        if state != before: s.set("protections", state)

    def view(self):
        return dict(powers=self.powers, protections=self.protect, trusted=[dict(name=KINDS[k], items=v) for k, v in self.items.items() if v])
