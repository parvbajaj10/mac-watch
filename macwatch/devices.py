"""Which of your own devices are connected through Tailscale right now."""
import json, os, shutil, socket, ssl, subprocess, threading, time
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


def ending(s, now, soon=30 * 86400):
    """[(name, when)] of your own devices that Tailscale signs out within a month."""
    me, out = s["Self"], []
    for p in [me, *(s.get("Peer") or {}).values()]:
        if p.get("UserID") != me.get("UserID") or not p.get("KeyExpiry"): continue
        at = datetime.strptime(p["KeyExpiry"][:19], "%Y-%m-%dT%H:%M:%S").replace(tzinfo=timezone.utc).timestamp()
        if now < at < now + soon: out.append((kind(p), at))
    return out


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

    @staticmethod
    def certificate(way, look=None):
        """When the certificate of the https address runs out. None without one, or when it could not be read."""
        if not (way or {}).get("https"): return None
        def ask():
            with socket.create_connection((way["host"], 443), 10) as c, ssl.create_default_context().wrap_socket(c, server_hostname=way["host"]) as t: return t.getpeercert()["notAfter"]
        try: return ssl.cert_time_to_seconds((look or ask)())
        except (OSError, ValueError, KeyError, TypeError): return None

    def expiring(self):
        """Once a day. When Tailscale signs a device out, the page stops opening there without a word, and that can be prevented once and for good."""
        now = self.e.now(); s = self.e.s
        if not s.get("phone") or now - (s.get("expiry_at") or 0) < 86400: return
        r = self.ask()
        try: got = ending(json.loads(r.stdout), now) if r is not None and r.returncode == 0 else None
        except (ValueError, KeyError, TypeError, AttributeError): got = None
        if got is None: return
        s.set("expiry_at", int(now)); by = {}
        for n, at in got: by[n] = min(at, by.get(n, at))
        end = self.certificate(s.get("phone")); late = end and end - now < 10 * 86400
        if late: self.e.alert("expiry", "look", "Tailscale", "certificate", f"The secure address of the app on your iPhone and iPad runs out on {datetime.fromtimestamp(end).day} {datetime.fromtimestamp(end):%B}, and Tailscale has not renewed it")
        for f in s.q("SELECT value FROM findings WHERE kind='expiry' AND status='open'"):
            if f["value"] == "certificate":
                if end and not late: self.e.over("expiry", "Tailscale", "certificate", "The secure address of the app was renewed")
            elif f["value"] not in by: self.e.over("expiry", "Tailscale", f["value"], f"Tailscale no longer signs out your {f['value']} soon")
        for n, at in by.items():
            day = datetime.fromtimestamp(at); self.e.alert("expiry", "look", "Tailscale", n, f"Tailscale signs out your {n} on {day.day} {day:%B}. After that this page no longer opens on your {'iPhone and iPad' if n == 'Mac' else n}")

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
