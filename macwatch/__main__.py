import errno, argparse, signal, sys, threading, time
import os, subprocess
from . import sources
from . import addons
from .live import Live
from .access import Access
from .away import Away
from .guard import Guard
from .devices import Devices, tailscale
from .engine import Engine
from .feeds import Feeds
from .geo import DATA, ROOT, Geo
from .updates import Updates
from .watch import Watch
from . import power
from .server import Hub, phone_path, secret, serve, sign, ticket
from .store import Store, damaged
from .wifi import Wifi
from .lookups import Lookups
from .breaches import Breaches
from .reach import Reach
from .agents import Agents
from .ports import Ports
from .lastview import LastView
from .seek import Seek


def main():
    ap = argparse.ArgumentParser(prog="mac-watch")
    ap.add_argument("command", nargs="?", default="open", choices=["open", "run", "stop", "import", "login", "phone", "test-alert", "off", "on", "door"])
    ap.add_argument("file", nargs="?", help="import: a file saved from 'littlesnitch log-traffic'.  login: on or off.  phone: on, off, or https for an app that also opens without this Mac")
    ap.add_argument("--port", type=int, default=8787)
    a = ap.parse_args()
    url = f"http://127.0.0.1:{a.port}"
    if a.command == "login":
        return login(a.file)
    if a.command == "test-alert":
        Store().set("test_alert", True)
        return print("A test notification should appear within 5 seconds. If not, allow notifications for Mac Watch in System Settings.")
    if a.command == "phone":
        return phone(a.file, a.port)
    if a.command == "door": return power.door(a.port)
    turn = os.environ.pop("MAC_WATCH_TURN", "")
    if a.command in ("off", "on") and not power.usable(a.port): return print("Only the usual copy, at port 8787, can be switched off and on.")
    if a.command == "off":
        done = power.off(a.port, lambda: halt(a.port), f"mac_watch={sign(secret(), 'browser')}"); print("Mac Watcher is switched off. Nothing of it runs, also after a restart. Turn it on again with: mac-watch on, or in the app." if done else "Mac Watcher is already switched off.", flush=True); return power.turned(turn)
    if a.command == "on":
        print("Mac Watcher is on again." if power.on(a.port, start) else "Mac Watcher is not switched off.", flush=True); return power.turned(turn)
    if a.command == "run" and power.state(): return power.settle(a.port)
    if a.command == "login" and power.state(): return print("Mac Watcher is switched off. Turn it on with: mac-watch on")
    if a.command == "stop":
        return print("mac-watch is stopped." if halt() else "mac-watch is not running.")
    show = lambda: subprocess.run(["/usr/bin/open", f"{url}/?open={ticket(secret())}"])       # lets your browser in
    if a.command == "open" and power.state(): print("Mac Watcher is switched off. Turn it on there, or with: mac-watch on"); return show()
    if a.command == "run" and running(a.port):
        print(f"mac-watch is already running: {url}")
        return show()
    if a.command == "open":
        if not running(a.port): start(a.port)
        if not running(a.port): return print(f"mac-watch did not start. The reason is in {LOG}")
        print(f"mac-watch is running: {url}\nYou can close this window. Stop it with: mac-watch stop")
        return show()
    store, feeds, hub = Store(), Feeds(), Hub()
    feeds.refresh(fetch=False)
    e = Engine(store, Geo(), feeds, hub.publish, live=a.command == "run")      # an import must not end what the running copy is recording
    e.access = Access(e); e.guard = Guard(e); e.away = Away(e); e.devices = Devices(e); e.live = Live(e); e.lookups = Lookups(e); e.breaches = Breaches(e); e.reach = Reach(e); e.seek = Seek(e); e.agents = Agents(e); e.ports = Ports(e); e.lastview = LastView(e); e.wifi = Wifi(e); e.knock = addons.Knock(e); e.updates = Updates(e); e.extra = Watch(e)
    if store.mended is not None:
        e.alert("repair", "look", "Mac Watcher", str(int(time.time())), "Mac Watcher's own records were damaged and are repaired. " + (f"They come from the copy of {store.mended}, so what came after that is missing" if store.mended else "There was no copy yet, so the history starts again today"))
    if a.command == "import":
        return load(e, a.file)
    for left in range(90, -1, -1):          # just after a switch the address can still be busy for up to 30 seconds
        try: srv = serve(e, hub, a.port); break
        except OSError as x:
            if x.errno != errno.EADDRINUSE or not left: raise
            time.sleep(.5)
    if store.get("phone") and store.get("phone_path") != phone_path(secret()): threading.Thread(target=phone, args=("https" if store.get("phone").get("https") else "on", a.port, store, True), daemon=True).start()      # the private path changed
    stop = threading.Event(); alive, now = store.get("alive"), int(time.time())
    waiting = [(alive, now)]
    def snitch():
        if waiting: e.catch_up(*waiting.pop())          # once: after a failure a second try would count twice
        sources.snitch(e.snitch_sample, stop, since=now)
    def upkeep():
        while True:
            try: feeds.refresh(); e.hush(); e.recheck(); store.prune(); store.copy(); trim(LOG); e.devices.expiring()
            except Exception as x:
                print("upkeep:", x, file=sys.stderr, flush=True)
                if damaged(x) and os.path.exists(AGENT): os._exit(1)      # macOS starts it again at once, and the start repairs it
            if stop.wait(1800): return
    jobs = dict(upkeep=upkeep, access=lambda: e.access.run(stop), knock=lambda: e.knock.run(stop), updates=lambda: e.updates.run(stop), lookups=lambda: e.lookups.run(stop), breaches=lambda: e.breaches.run(stop), reach=lambda: e.reach.run(stop), seek=lambda: e.seek.run(stop), lastview=lambda: e.lastview.run(stop), agents=lambda: e.agents.run(stop), places=lambda: e.extra.run(stop), santa=lambda: addons.programs(e.program, stop, on_read=e.read, then=e.settle, heard=e.check.santa), nettop=lambda: sources.nettop(e.nettop_sample, stop),
                sensors=lambda: sources.sensors(e.sensor, stop), micro=lambda: sources.micro_snitch(e.device, stop), snitch=snitch,
                location=lambda: sources.location(e.follow, stop, os.path.join(DATA, "location.json")), check=lambda: e.check.run(stop))
    for name, job in jobs.items():
        threading.Thread(target=e.check.keep, args=(name, job, stop), daemon=True).start()
    def quit(*_): stop.set(); threading.Thread(target=srv.shutdown).start()
    signal.signal(signal.SIGTERM, quit); signal.signal(signal.SIGINT, quit)
    print(f"mac-watch is running: {url}   (Control C stops it)", flush=True)
    helper = os.path.join(ROOT, "Mac Watch.app")
    if os.path.isdir(helper):
        subprocess.run(["/usr/bin/open", "-g", helper])
    srv.serve_forever(); time.sleep(0.5)


def running(port):
    import socket
    with socket.socket() as s:
        s.settimeout(1)
        return s.connect_ex(("127.0.0.1", port)) == 0


AGENT = power.plist(power.MAIN)
LOG = os.path.join(DATA, "mac-watch.log")
def trim(path, most=2_000_000):
    """The log keeps its last part. A fault that repeats for months must not fill the disk."""
    try:
        if os.path.getsize(path) <= most: return
        with open(path, "r+b") as f: f.seek(-most // 4, 2); rest = f.read(); f.seek(0); f.write(rest[rest.find(b"\n") + 1:]); f.truncate()
    except OSError: pass


def start(port):
    """Runs on its own, so the Terminal window can be closed. With start at login on, macOS keeps it running."""
    if (port == 8787 or power.MAIN != "local.mac-watch") and os.path.exists(AGENT):
        job = f"gui/{os.getuid()}"; subprocess.run(["/bin/launchctl", "bootstrap", job, AGENT], capture_output=True); subprocess.run(["/bin/launchctl", "kickstart", f"{job}/{power.MAIN}"], capture_output=True)
        for _ in range(600):
            if running(port): return
            if _ > 50 and not power.held(power.MAIN): break          # macOS did not take it. As long as it has it, a second copy would only be in the way
            time.sleep(.1)
        else: return
    with open(LOG, "ab") as f:
        if f.tell() > 1_000_000: f.truncate(0)
        subprocess.Popen([os.path.join(ROOT, "mac-watch"), "run", "--port", str(port)], stdin=subprocess.DEVNULL, stdout=f, stderr=f, start_new_session=True)
    for _ in range(100):
        if running(port): return
        time.sleep(.1)


def halt(port=None):
    """Stops the copy that runs under this account, or only the one at this port. True when there was one."""
    ask = ["/usr/sbin/lsof", "-a", "-t", "-nP", "-u", str(os.getuid()), "-c", "/[Pp]ython/", f"-iTCP@127.0.0.1:{port}", "-sTCP:LISTEN"] if port else ["/usr/bin/pgrep", "-U", str(os.getuid()), "-f", "[Pp]ython.* -m macwatch run"]
    r = subprocess.run(ask, capture_output=True, text=True)
    for pid in map(int, r.stdout.split()):
        try:
            os.kill(pid, signal.SIGTERM)
            for _ in range(200): os.kill(pid, 0); time.sleep(.1)      # until it is really gone, so that two never write at once
        except ProcessLookupError: pass
    return bool(r.stdout.split())


def login(want):
    """Starts mac-watch when you log in, as you, without admin rights. 'off' removes it again."""
    import plistlib
    label, uid = "local.mac-watch", os.getuid()
    path = AGENT
    if want not in ("on", "off"):
        return print("Starts at login: " + ("yes" if os.path.exists(path) else "no") + ".  Change it with: mac-watch login on|off")
    subprocess.run(["/bin/launchctl", "bootout", f"gui/{uid}/{label}"], capture_output=True)
    if want == "off":
        if os.path.exists(path): os.remove(path)
        return print("mac-watch no longer starts at login.")
    halt()
    with open(path, "wb") as f:
        plistlib.dump(dict(Label=label, ProgramArguments=[os.path.join(ROOT, "mac-watch"), "run"], RunAtLoad=True,
                           KeepAlive={"SuccessfulExit": False}, ProcessType="Interactive", StandardErrorPath=LOG), f)      # "Background" is starved for minutes right after login
    r = subprocess.run(["/bin/launchctl", "bootstrap", f"gui/{uid}", path], capture_output=True, text=True)
    print("mac-watch is running and starts at every login." if r.returncode == 0 else "macOS refused: " + r.stderr.strip())


def phone(want, port, store=None, quiet=False):
    """Shows the page on your own iPhone and iPad through Tailscale. It is never public.
    on: plain http, because Tailscale already encrypts everything between your devices, and an https certificate puts
    this Mac's Tailscale name in a public register for good. https: your own choice, once Tailscale may make certificates.
    Only then iOS lets the app keep a copy of itself, so that it also opens while this Mac cannot be reached."""
    import json
    store, run = store or Store(), tailscale
    now = store.get("phone")
    if want not in ("on", "off", "https"):
        return print(f"Phone access: https://{now['host']}" if now and now.get("https") else f"Phone access: http://{now['host'].split('.')[0]}" if now else "Phone access is off.  Turn it on with: mac-watch phone on")
    if want == "off":
        store.set("phone", None); run("serve", "--https=443", "off"); run("serve", "--http=80", "off")
        return print("Phone access is off.")
    r = run("status", "--json")
    s = json.loads(r.stdout) if r and r.returncode == 0 else {}
    if s.get("BackendState") != "Running":
        return print("Open the Tailscale app on this Mac and sign in, then run this again.")
    me = s["Self"]; host = me["DNSName"].rstrip("."); user = s["User"][str(me["UserID"])]["LoginName"]
    safe = want == "https"
    if safe and host not in (s.get("CertDomains") or []):
        return print("Tailscale may not make certificates yet. On its DNS page, under HTTPS Certificates, choose Enable HTTPS.\nThe name of this Mac there becomes public for good, so give it a neutral one first. Now it is: " + host.split(".")[0])
    r = run("serve", "--bg", "--https=443" if safe else "--http=80", f"http://127.0.0.1:{port}{phone_path(secret())}")
    if r is None or r.returncode:
        return print("Tailscale said: " + (r.stderr or r.stdout if r else "nothing").strip())
    store.set("phone", dict(host=host, user=user, **(dict(https=True) if safe else {}))); store.set("phone_path", phone_path(secret()))
    run("serve", "--http=80" if safe else "--https=443", "off")          # one way in, not two
    if quiet: return
    if safe: return print(f"On your iPhone or iPad, signed in to Tailscale as the same person, open in Safari:\n\n    https://{host}\n\nThen Share, Add to Home Screen, and open it once from there. From then on it also opens without this Mac.")
    print(f"On your iPhone or iPad, signed in to Tailscale as the same person, open:\n\n    http://{host.split('.')[0]}\n    http://{host}   (if the short one does not open)\n\nThen Share, Add to Home Screen, for full screen.")


def load(e, path):
    """Little Snitch history teaches the watch what is normal, so it skips the learning day."""
    started, n, oldest = e.s.get("started") // 60 * 60, 0, None
    with open(path, encoding="utf-8", errors="replace") as f:
        first = next((sources.when(r["ts"]) for r in sources.snitch_rows(f)), None)
    if first is None:
        return print("Nothing to import in that file.")
    e.s.x("DELETE FROM incoming WHERE first<?", started)
    e.s.x("DELETE FROM flows WHERE minute>=? AND minute<?", first // 60 * 60, started)      # importing twice must not count twice
    with open(path, encoding="utf-8", errors="replace") as f:
        batch, at = [], None
        def flush():
            if batch: e.sample(batch, at, live=False)
        for r in sources.snitch_rows(f):
            try: ts = sources.when(r["ts"])
            except ValueError: continue
            if ts >= started: continue          # live collection already has it
            if ts != at: flush(); batch, at = [], ts
            r["app"] = e.known.name(r["path"])
            if r.get("incoming"): e.incoming([r], ts, live=False); continue
            batch.append(r); n += 1; oldest = min(oldest or ts, ts)
        flush()
    if oldest and started - oldest > 86400: e.s.set("learn_until", min(e.s.get("learn_until") or int(time.time()), int(time.time())))
    print(f"imported {n:,} rows")


if __name__ == "__main__":
    main()
