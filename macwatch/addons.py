"""Two free tools that see what Mac watch cannot: KnockKnock (everything that can start by itself) and Santa (every program that runs)."""
import json, os, plistlib, re, subprocess, time

KNOCK = "/Applications/KnockKnock.app/Contents/MacOS/KnockKnock"
PROGRAMS = "/Library/Application Support/mac-watch/programs.log"
# Rare places that real software hardly ever uses. Anything new here is worth a look even when it is signed.
RARE = {"Startup Scripts", "Event Rules", "Cron Jobs", "Login/Logout Hooks", "Library Inserts", "Authorization Plugins", "Periodic Scripts", "Kernel Extensions", "Dir. Services Plugins"}
COVERED = {"Browser Extensions", "System Extensions", "Shell Configuration Files"}      # watched elsewhere, or edited by hand every day
UNREADABLE = 100013


def scan():
    """KnockKnock's own scan with its online lookup switched off, so nothing leaves this Mac. Takes about a minute at low priority."""
    try: r = subprocess.run(["/usr/bin/nice", "-n", "15", KNOCK, "-whosthere", "-skipVT"], capture_output=True, text=True, errors="replace", timeout=400, stdin=subprocess.DEVNULL)
    except (OSError, subprocess.TimeoutExpired): return None
    try: return json.loads(r.stdout[r.stdout.index("{"):])
    except ValueError: return None


def mine(i):
    """True for Mac Watcher's own login item. The command is read from the file itself, so a borrowed name or an edited file still counts as new."""
    from .access import own
    try:
        with open(i["plist"], "rb") as f: return own(i["plist"], plistlib.load(f).get("ProgramArguments"))
    except Exception: return False


def items(data):
    """{id: (group, name, path, signed)}. The id survives updates that only change a version number."""
    out = {}
    for group, rows in data.items():
        if group in COVERED: continue
        for i in rows:
            if mine(i): continue
            path = i.get("path") or i.get("command") or i.get("name", ""); status = (i.get("signature(s)") or {}).get("signatureStatus")
            out[f"{group}|" + re.sub(r"\d+(\.\d+)+", "*", path)] = (group, str(i.get("name") or os.path.basename(path)), path, None if status in (UNREADABLE, None) else status == 0)
    return out


class Knock:
    def __init__(self, engine): self.e = engine

    def check(self, look=scan, every=86400):
        s = self.e.s
        if (look is scan and not os.path.exists(KNOCK)) or self.e.now() - s.get("knock_at", 0) < every: return
        self.e.knock_fails += 1                    # until it worked
        data = look()
        if not data: return
        now, known = items(data), s.get("knock")
        if known is not None:
            for k, (group, name, path, signed) in now.items():
                if k not in known and (signed is False or group in RARE):
                    self.e.alert("startup", "look", name, path, f"KnockKnock found something new that can start by itself: {name} ({group.lower()}). {'It is not signed by a known developer' if signed is False else path}")
        self.e.knock_fails = 0; s.set("knock", sorted(now)); s.set("knock_at", int(self.e.now()))
        s.set("knock_view", dict(n=len(now), unsigned=sorted({f"{n} ({p})" for _, n, p, ok in now.values() if ok is False})))

    def run(self, stop):
        if stop.wait(120): return                  # let the Mac settle after start
        while True:
            try: self.check()
            except Exception as x: print("knockknock:", type(x).__name__, x)
            if stop.wait(1800): return


def program(line):
    """One line of Santa's record, or None. Values cannot hold a '|', Santa replaces it."""
    i = line.find(" action=EXEC|")
    if i < 0 or not line.endswith("\n"): return None
    f = dict(p.split("=", 1) for p in line[i + 1:].rstrip("\n").split("|") if "=" in p)
    m = re.match(r"\[(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)", line)
    if not f.get("path") or not m: return None
    import calendar
    return dict(ts=calendar.timegm(time.strptime(m[1], "%Y-%m-%dT%H:%M:%S")), path=f["path"], url=f.get("quarantine_url", ""), blocked=f.get("decision") == "DENY", signed="cert_cn" in f)


def reading(line):
    """One line about a watched file: who opened which browser's passwords or cookies."""
    i = line.find(" action=FILE_ACCESS|")
    if i < 0 or not line.endswith("\n"): return None
    f = dict(p.split("=", 1) for p in line[i + 1:].rstrip("\n").split("|") if "=" in p); m = re.match(r"\[(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)", line)
    if not m or not f.get("processpath") or not f.get("policy_name", "").startswith("MacWatch"): return None
    import calendar
    name = os.path.basename(f.get("path", "")); kind = "keychain" if f["policy_name"] == "MacWatchKeychain" else "passwords" if name.startswith(("Login Data", "logins.json", "key4.db")) else "cookies"
    return dict(ts=calendar.timegm(time.strptime(m[1], "%Y-%m-%dT%H:%M:%S")), ppid=int(f["ppid"]) if f.get("ppid", "").isdigit() else 0, path=f["processpath"], owner=f["policy_name"][8:], kind=kind)


def programs(on_program, stop, path=PROGRAMS, on_read=lambda r: None, then=lambda: None, heard=lambda: None):
    at, node = 0, None
    while not stop.wait(2):      # soon enough to still find out who started a program
        then()
        try:
            with open(path, encoding="utf-8", errors="replace") as f:
                st = os.fstat(f.fileno())
                if st.st_ino != node or st.st_size < at: at, node = 0, st.st_ino
                f.seek(at)
                while True:
                    line = f.readline()
                    if not line.endswith("\n"): break
                    at = f.tell(); p = program(line)
                    if p: heard(); on_program(p); continue
                    r = reading(line)
                    if r: heard(); on_read(r)
        except OSError: continue                   # Santa is not set up
