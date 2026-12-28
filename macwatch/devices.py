"""Which of your own devices are connected through Tailscale right now."""
import json, os, shutil, subprocess, threading, time
from datetime import datetime, timezone

APP = "/Applications/Tailscale.app/Contents/MacOS/Tailscale"


def tailscale(*a):
    """The app and the command line version each talk to their own service, so try both. None when neither is installed."""
    r = None
    for t in (APP, shutil.which("tailscale") or "/opt/homebrew/bin/tailscale"):
        if os.path.exists(t):
            try: r = subprocess.run([t, *a], capture_output=True, text=True, errors="replace", timeout=20, stdin=subprocess.DEVNULL, env={**os.environ, "TAILSCALE_BE_CLI": "1"})
            except (OSError, subprocess.TimeoutExpired): continue
            if r.returncode == 0: return r
    return r


def offer_exit(on, ask=None):
    """Offers this Mac to your own devices as their way to the internet. Your account at Tailscale still has to allow it once."""
    ask = ask or tailscale
    if on:
        r = ask("set", "--advertise-exit-node=true")
        if r is None or r.returncode: return dict(ready=False, offered=False, error="Tailscale did not accept it. Is it running on this Mac?")
    r = ask("status", "--json"); s = json.loads(r.stdout) if r and r.returncode == 0 else {}; me = s.get("Self") or {}
    if me.get("ExitNodeOption"): return dict(ready=True, offered=True)
    p = ask("debug", "prefs")
    try: offered = "0.0.0.0/0" in (json.loads(p.stdout).get("AdvertiseRoutes") or [])
    except (AttributeError, ValueError): offered = False
    return dict(ready=False, offered=offered)


def kind(p):
    name = (p.get("DNSName") or "").split(".")[0].lower()
    return {"iOS": "iPad" if "ipad" in name else "phone", "macOS": "Mac", "android": "phone", "tvOS": "Apple TV"}.get(p.get("OS"), name or "device")


def parse(s, now):
    """[{name, on}], this Mac first. Only your own devices, and none that has been gone for a month."""
    me, up, out = s["Self"], s.get("BackendState") == "Running", []
    for p in [me, *(s.get("Peer") or {}).values()]:
        if p.get("UserID") != me.get("UserID"): continue
        on = up and bool(p.get("Online"))
        if not on and p is not me:
            try: seen = now if p["LastSeen"].startswith("0001") else datetime.strptime(p["LastSeen"][:19], "%Y-%m-%dT%H:%M:%S").replace(tzinfo=timezone.utc).timestamp()
            except (KeyError, ValueError): seen = 0
            if up and now - seen > 30 * 86400: continue
        name, n = kind(p), 2
        while name in [d["name"] for d in out]: name = f"{kind(p)} {n}"; n += 1
        out.append(dict(name=name, on=on))
    return out[:6]


class Devices:
    """Asked only while somebody is looking at the page, at most every 12 seconds."""
    def __init__(self, engine, ask=lambda: tailscale("status", "--json")):
        self.e, self.ask, self.at, self.now, self.lock = engine, ask, 0, [dict(d, on=False) for d in engine.s.get("devices") or []] or [dict(name="Mac", on=True)], threading.Lock()
        self.seen, self.job = {}, None

    def view(self, wait=1.5):
        """What is known now. A slow answer from Tailscale must not hold up the page: it shows at the next look."""
        with self.lock:
            due = time.time() - self.at > 12 and not (self.job and self.job.is_alive())
            if due: self.at = time.time(); self.job = threading.Thread(target=self.fetch, daemon=True); self.job.start()
        if due: self.job.join(wait)
        return self.now

    def fetch(self):
        r = self.ask()
        if r is not None:
            try: got = parse(json.loads(r.stdout), time.time()) if r.returncode == 0 else []
            except (ValueError, KeyError, TypeError, AttributeError): got = []
            known = self.e.s.get("devices") or [dict(name="Mac", on=False)]
            if any(d["on"] for d in got):
                if [d["name"] for d in got] != [d["name"] for d in known]: self.e.s.set("devices", got)
                for d in got:
                    if d["on"]: self.seen[d["name"]] = self.at
                    elif self.at - self.seen.get(d["name"], 0) < 45: d["on"] = True      # phones drop out for a few seconds when they sleep
                self.now = got
            else: self.now = [dict(d, on=False) for d in known]      # Tailscale is off here, so nothing can be connected to this Mac
