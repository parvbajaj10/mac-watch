"""Mac Watcher with invented data, for trying it out and for screenshots. Reads nothing from this Mac and records nothing.
Run: /usr/bin/python3 tools/demo.py      Then open the address it prints."""
import os, random, shutil, socket, sys, tempfile, threading, time
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
real = os.path.join(ROOT, "data"); fake = os.environ["MAC_WATCH_DATA"] = tempfile.mkdtemp(prefix="mac-watch-demo-")
os.symlink(os.path.join(real, "geo"), os.path.join(fake, "geo")); sys.path.insert(0, ROOT)
from macwatch import engine, server
from macwatch.engine import Engine
from macwatch.feeds import Feeds, FEEDS
from macwatch.geo import Geo
from macwatch.server import Hub, serve, ticket, secret
from macwatch.store import Store
from macwatch.updates import Updates

def free(first=8790):
    """The first port nobody uses, so another server of yours is not in the way."""
    for port in range(first, first + 30):
        with socket.socket() as s:
            if s.connect_ex(("127.0.0.1", port)): return port
    raise SystemExit("No free port between 8790 and 8819.")


PORT, NOW, rnd = free(), int(time.time()), random.Random(4)
nobody = lambda path: ("", "", "ok"); engine.signer = nobody; server.signer = nobody; server.about = lambda *a: ""; server.wall = lambda: "Little Snitch"       # no look at the programs really installed here
# Public addresses of large services. Who contacts whom, when and how much is made up.
SITES = {"github.com": "140.82.112.4", "apple.com": "17.253.144.10", "fonts.example": "142.250.72.14", "fastcdn.example": "104.16.132.229", "mailbox.example": "13.107.42.14", "cloudfiles.example": "162.125.248.18",
         "dailynews.example": "151.101.1.140", "songstream.example": "35.186.224.25", "backups.example": "177.71.128.10", "notes-sync.example": "13.112.0.10", "photofilters.example": "13.54.0.10", "forecast.example": "13.244.0.10", "teamchat.example": "13.126.0.10", "museum.example": "13.36.0.10"}
APPS = {"Safari": ["github.com", "dailynews.example", "fastcdn.example", "fonts.example", "museum.example"], "Mail": ["mailbox.example", "apple.com"], "Music": ["songstream.example", "apple.com"], "Notes Sync": ["cloudfiles.example", "notes-sync.example"],
        "Photo Editor": ["fastcdn.example", "photofilters.example"], "Team Chat": ["teamchat.example", "fastcdn.example"], "Backup": ["cloudfiles.example", "backups.example"], "Weather": ["apple.com", "forecast.example"]}
FEW = {n: s.split() for n, s in {"Podcasts": "songstream.example fastcdn.example", "Code Editor": "github.com", "Terminal": "github.com", "Video Calls": "teamchat.example", "Calendar": "mailbox.example", "Reminders": "apple.com", "Maps": "apple.com fastcdn.example", "Books": "apple.com",
        "Recipe Box": "fastcdn.example", "Language Tutor": "forecast.example", "Invoice Maker": "cloudfiles.example", "Travel Planner": "museum.example fonts.example", "Garden Log": "notes-sync.example", "Voice Memos": "apple.com", "Window Snapper": "github.com", "Reader": "dailynews.example"}.items()}          # quieter ones: each still gets its own light


def row(app, host, size=1.0, denied=0):
    out = int(rnd.lognormvariate(9, 1.4) * size); far = rnd.uniform(120, 260)
    return dict(app=app, path=f"/Applications/{app}.app/Contents/MacOS/{app}", ip=SITES[host], host=host, port=443, proto="tcp", bout=0 if denied else out, bin=0 if denied else int(out * rnd.uniform(1, 9)), conns=0 if denied else 1, denied=denied, rtt=far)


class Quiet:
    """Stands in for the parts that would look at the real Mac."""
    permissions = {}
    def __init__(self, **k): self.__dict__.update(k)
    def view(self, *a, **k): return None


def main():
    hub = Hub(); feeds = Feeds(); feeds.status = [dict(name=f["name"], what=f["what"], sure=f.get("sure", True), entries=n, updated=NOW - 1800, error=None, kind=f["kind"], url=f["url"]) for f, n in zip(FEEDS, (4, 1540, 62, 610, 940, 320, 380))]
    e = Engine(Store(), Geo(), feeds, hub.publish); e.set_home(51.51, -0.13, "London"); e.s.set("started", NOW - 9 * 86400); e.s.set("learn_until", NOW)
    e.devices = Quiet(view=lambda *a: [dict(name="Mac", on=True)]); e.live = Quiet(view=lambda *a: None); e.away = Quiet(view=lambda *a: []); e.wifi = Quiet(); e.guard = Quiet(); e.extra = Quiet(typing=["Window Snapper"], backup=dict(name="Backup", ok=True, text="Time Machine is on, to Vault. The last one finished today"))
    hole = lambda name, have, to, n, worst, hot=(): dict(name=name, have=have, to=to, n=n, worst=worst, left=0, exploited=list(hot), evil=False); old = lambda name, have, new, **k: dict(name=name, have=have, new=new, since=0, **k)
    e.updates = Updates(e); e.updates.click = lambda *a: True; e.updates.state = dict(light_at=NOW - 5400, deep_at=NOW - 2 * 86400, holes={"imagetool": dict(n=3, worst=9.5, exploited=["CVE-0000-0001"]), "webfetch": dict(n=1, worst=5, exploited=[])},
        apps=[old("Fast Browser", "128.0", "146.0", web=True, token="fast", path="/x", brew=True), old("Photo Editor", "4.1", "4.6", web=False, token="photo", path="/x", brew=False), old("Team Chat", "9.0", "9.2", web=False, token="chat", path="/x", brew=False)],
        brew=[old("imagetool", "2.1", "2.3", big=[]), old("webfetch", "8.1", "8.4", big=["videotool 6.0 to 7.1"]), old("jsonview", "1.6", "1.8", big=[]), dict(old("videotool", "6.0", "7.1", big=["videotool 6.0 to 7.1"]), since=NOW - 3600)],
        packages=dict(checked=412, places=[dict(kind="python", name="scripts", path="/x", holes=[hole("picturelib", "9.3.0", "10.0.1", 4, 8.8, ["CVE-0000-0002"]), hole("webclient", "2.25.0", "2.32.4", 2, 6.1)]), dict(kind="project", name="my-website", path="/x", holes=[hole("parser", "7.3.0", "8.1.1", 1, 8.7)])]))
    ago = lambda days: NOW - int(days * 86400)
    perm = lambda *p: [dict(app=a, since=ago(d)) for a, d in p]
    e.access = Quiet(permissions=dict(Camera=[]), view=lambda: dict(typing=e.extra.typing, backup=e.extra.backup, powers=[dict(name="Reader View", can="Read and change every page")], protections=[dict(name=n, ok=ok, text=t) for n, ok, t in (("System Integrity Protection", True, "On"), ("FileVault", True, "On"), ("Firewall", True, "On"), ("Automatic security updates", True, "On"))],
        trusted=[dict(name="Browser extension", items=["Reader View (Safari)"])], knock=dict(n=212, unsigned=[], at=NOW - 7200, failed=False, here=True), santa=dict(here=False, programs=[]), incoming=[], now=[], recent=[dict(kind="camera", app="Team Chat", detail="", n=4, last=NOW - 5000, secs=5400), dict(kind="microphone", app="Team Chat", detail="", n=6, last=NOW - 5000, secs=6100)],
        doors=[], firewall=True, permissions={"Camera": perm(("Team Chat", 90)), "Microphone": perm(("Team Chat", 90), ("Voice Memos", 200)), "Screen recording": perm(("Team Chat", 40)), "Control this Mac": [], "Read all files": perm(("Backup", 300))}, openers=[], wifi=dict(ok=True, text="WPA3. Well protected")))
    port = lambda n, app, reach, days, **k: dict(dict(pid=n, port=n, app=app, reach=reach, usual="", folder="", by=[], since=ago(days), session=None, sharing=False, guests=[], me=False, can=False), **k)
    e.ports = Quiet(stop=lambda *a: dict(error="Nothing is stopped in the demo."), view=lambda: dict(firewall=True, ports=[port(7000, "ControlCenter", "network", 6, usual="AirPlay Receiver"), port(3000, "node", "network", .1, folder="my-website", by=["Terminal"], can=True, guests=[dict(name="Safari", n=2)]),
        port(5432, "postgres", "mac", 6, usual="PostgreSQL database", guests=[dict(name="node", n=1)]), port(8000, "Python", "mac", .02, folder="scripts", session=dict(id="demo", title="Tidy up the photo importer"), can=True), port(PORT, "Mac Watcher", "mac", 0, me=True)]))
    e.check.lines = lambda: []; e.alerts = True; e.alerts_at = NOW + 10 ** 8
    for t in range(ago(7), NOW, 900):
        h = time.localtime(t).tm_hour; busy = .15 if h < 7 else 1 if h < 19 else .6
        e.sample([row(a, rnd.choice(s), 40 * busy) for a, s in APPS.items() if rnd.random() < busy] + [row(a, rnd.choice(s), 4 * busy) for a, s in FEW.items() if rnd.random() < busy / 2], t, live=False)
    e.sample([row(a, s[0], 2) for a, s in FEW.items()], NOW - 60, live=False); e.sample([row("Free Video Converter", "backups.example", denied=3)], NOW - 120, live=False)
    e.s.x("DELETE FROM findings"); e.s.x("DELETE FROM events")
    e.finding(NOW - 240, "malware", "danger", "Free Video Converter", "203.0.113.66", "", "Free Video Converter tried to reach bad-site.example: site serving malware right now, listed by URLhaus")
    e.finding(NOW - 4200, "permission", "look", "Photo Editor", "ScreenCapture|photo.editor", "", "Photo Editor was given a new permission: screen recording")
    e.finding(NOW - 9100, "first-country", "look", "Notes Sync", "JP", SITES["notes-sync.example"], "Notes Sync contacted a new country: JP (Amazon.com, Inc.)")
    e.finding(NOW - 16000, "new-app", "look", "Weather", "", SITES["apple.com"], "Weather went online for the first time")
    e.s.x("UPDATE findings SET notified=1")
    srv = serve(e, hub, PORT)
    def traffic():
        while True:
            e.sample([row(a, rnd.choice(APPS[a]), 3) for a in rnd.sample(list(APPS), 3)] + [row(a, rnd.choice(FEW[a])) for a in rnd.sample(list(FEW), 2)] + ([row("Free Video Converter", "backups.example", denied=2)] if rnd.random() < .12 else [])); time.sleep(1.6)
    threading.Thread(target=traffic, daemon=True).start()
    print(f"Demo with invented data: http://localhost:{PORT}/?open={ticket(secret())}\nStop it with Control C.", flush=True)      # localhost, so its sign-in never replaces the one of the real page on 127.0.0.1
    try: srv.serve_forever()
    except KeyboardInterrupt: pass
    finally: shutil.rmtree(fake, ignore_errors=True)


if __name__ == "__main__":
    import signal; signal.signal(signal.SIGTERM, lambda *_: (_ for _ in ()).throw(KeyboardInterrupt()))
    main()
