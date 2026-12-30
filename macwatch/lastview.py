"""The last known view: this page itself with its last data, packed into one file in your own iCloud, so an iPhone or iPad can open it while this Mac sleeps.
Off until you switch it on. One file, always the same, replaced every ten minutes. It needs no server, and its own policy forbids it every connection.
Left out: flagged commands and Claude's notes about them, settings and keys. Home is rounded to about ten kilometres."""
import base64, collections, gzip, json, os, re, subprocess, sys, time
from urllib.parse import parse_qs, quote
from .geo import DATA, ROOT

FOLDER = os.path.expanduser("~/Library/Mobile Documents/iCloud~is~workflow~my~workflows/Documents")      # what the Shortcuts app sees on all your devices
EVERY, LATE, WEB = 600, 3 * 3600, os.path.join(ROOT, "web")
UPLOADED = 'ObjC.import("Foundation"); function run(a) { const r = Ref(); $.NSURL.fileURLWithPath(a[0]).getResourceValueForKeyError(r, "NSURLUbiquitousItemIsUploadedKey", null); return String(ObjC.unwrap(r[0])); }'
BOOT = """<script>(async () => {
  const bytes = s => Uint8Array.from(atob(s), c => c.charCodeAt(0)), D = JSON.parse(await new Response(new Blob([bytes(document.getElementById("packed").textContent)]).stream().pipeThrough(new DecompressionStream("gzip"))).text());
  const say = (x, status = 200) => new Response(JSON.stringify(x), { status }), rows = c => c.t.map((_, i) => Object.fromEntries(Object.keys(c).map(k => [k, c[k][i]]))); window.LAST = { at: D.at, door: D.door, ask: window.fetch.bind(window) };
  const style = document.createElement("style"); style.textContent = D.files["style.css"]; document.head.append(style); document.documentElement.classList.add("still");
  window.fetch = async (u, o) => { u = String(u); if (u === "/land.bin") return new Response(bytes(D.land)); if (u === "/land.txt") return new Response(D.files["land.txt"]); if (o && o.method === "POST") return say({}, 503);
    if (u.startsWith("/api/replay")) { const at = +(u.split("at=")[1] || 0); return say(rows(D.replay).filter(r => r.t >= at)); }
    const k = u.replace(/&after=\\d+/, ""), x = D.api[k]; return x == null ? say({}, 404) : say(k === u ? x : { ...x, new: [] }); };
  window.EventSource = class { constructor() { const E = D.live; let i = 0; const go = () => { if (!E.length) return; const [t, m] = E[i]; if (this.onmessage) this.onmessage({ data: JSON.stringify(m) }); i = (i + 1) % E.length; this.next = setTimeout(go, i ? Math.min(8000, Math.max(200, 1000 * (E[i][0] - t))) : 2000); }; this.next = setTimeout(go, 600); } close() { clearTimeout(this.next); } };
  const url = s => URL.createObjectURL(new Blob([s], { type: "text/javascript" })), globe = JSON.stringify(url(D.files["globe.js"])), tree = JSON.stringify(url(D.files["tree.js"].replaceAll('"/globe.js"', globe)));
  await import(url(D.files["app.js"].replaceAll('"/globe.js"', globe).replaceAll('"/tree.js"', tree)));
})().catch(e => { document.getElementById("status").textContent = "This iPhone or iPad could not open it: " + e; });</script>"""
# door: this Mac's address inside your own Tailscale network, the only place the saved page may ask anything.
POLICY = "default-src 'none'; script-src 'unsafe-inline' blob:; style-src 'unsafe-inline'; img-src data: blob:; base-uri 'none'; form-action 'none'"


def private(root=ROOT, data=DATA):
    """Every value in .env and the key of the page. Site names can contain one, such as a NextDNS profile."""
    out = set()
    for path in (os.path.join(root, ".env"), os.path.join(data, "key")):
        try:
            with open(path, encoding="utf-8", errors="replace") as f: out |= {l.split("=", 1)[-1].strip().strip("'\"") for l in f if not l.startswith("#")}
        except OSError: pass
    return sorted((w for w in out if len(w) >= 6), key=len, reverse=True)


def policy(door): return POLICY.replace("img-src data: blob:;", f"img-src data: blob: {door}; connect-src {door};") if door else POLICY


def pack(data, web=WEB, hide=()):
    """The page and its data as one address that Safari opens without any server."""
    def read(name):
        with open(os.path.join(web, name), encoding="utf-8") as f: return f.read()
    with open(os.path.join(web, "land.bin"), "rb") as f: land = base64.b64encode(f.read()).decode()
    said = json.dumps(data, separators=(",", ":"))
    for w in hide: said = re.sub(re.escape(json.dumps(w)[1:-1]), "hidden", said, flags=re.I)
    data = dict(json.loads(said), land=land, files={n: read(n) for n in ("globe.js", "tree.js", "app.js", "style.css", "land.txt")})
    packed = base64.b64encode(gzip.compress(json.dumps(data, separators=(",", ":")).encode(), 9)).decode()
    page = re.sub(r'<link rel="(manifest|apple-touch[^"]*|stylesheet)"[^>]*>\n?', "", read("index.html")); start = '<script type="module" src="/app.js"></script>'
    if page.count(start) != 1 or page.count('<meta charset="utf-8">') != 1: raise ValueError("the page is not laid out as expected")
    rules = policy(data.get("door")); page = page.replace('class="pill">Live<', 'class="pill off">Checking<').replace(start, f'<script type="text/plain" id="packed">{packed}</script>{BOOT}').replace('<meta charset="utf-8">', f'<meta charset="utf-8"><meta http-equiv="Content-Security-Policy" content="{rules}">')
    return "data:text/html;base64," + base64.b64encode(page.encode()).decode()


def write(path, data):
    """Into the same file, never a new one in its place: iCloud would send that as another document, and an iPhone that still knows the old one cannot open it."""
    with open(path, "r+b" if os.path.exists(path) else "wb") as f: f.write(data); f.truncate()
    os.chmod(path, 0o644)


def uploaded(path):
    """True once iCloud has this version, None when macOS does not say."""
    try: r = subprocess.run(["/usr/bin/osascript", "-l", "JavaScript", "-e", UPLOADED, path], capture_output=True, text=True, timeout=20, stdin=subprocess.DEVNULL)
    except (OSError, subprocess.TimeoutExpired): return None
    return {"true": True, "false": False}.get(r.stdout.strip())


class LastView:
    def __init__(self, engine, folder=FOLDER, sent=uploaded, clock=time.monotonic):
        self.e, self.folder, self.sent, self.clock = engine, folder, sent, clock; self.path = os.path.join(folder, "Mac Watcher", "Last view.txt"); self.next = self.ask = 0; self.good, self.why = clock(), ""; self.recent = collections.deque(maxlen=100); send = engine.publish
        def publish(m): self.heard(m); send(m)
        engine.publish = publish      # the clock stands still while the Mac sleeps

    def on(self): return self.e.s.get("lastview") is True

    def run(self, stop):
        while not stop.wait(15): self.tick()

    def tick(self):
        if not self.on(): return
        t = self.clock(); wall = self.e.now()
        if t >= self.next or not self.why and wall - (self.e.s.get("lastview_at") or 0) >= EVERY:      # also at once after waking up
            self.next = t + EVERY; self.ask = t + 45 if self.save() else 0
        elif self.ask and t >= self.ask:
            got = self.sent(self.path); self.ask = t + 120 if got is False else 0
            if got is not False: self.good = t          # no answer is no alarm
            if got: self.e.s.set("lastview_sent", int(wall))

    def save(self):
        try:
            os.makedirs(os.path.dirname(self.path), exist_ok=True); write(self.path, pack(self.data(), hide=private()).encode())
            old = self.path[:-3] + "pdf"          # the still picture this replaced
            if os.path.exists(old): os.unlink(old)
            self.e.s.set("lastview_at", int(self.e.now())); self.why = ""; return True
        except (ValueError, KeyError, TypeError) as x: print("last view:", type(x).__name__, x, file=sys.stderr, flush=True); self.why = "page"; return False
        except OSError as x: self.why = "refused" if isinstance(x, PermissionError) else "disk"; return False

    def heard(self, m):
        """The newest streaks, to play again. Nothing is kept on disk."""
        if m.get("type") == "flows" and m.get("items"): self.recent.append((m["t"], dict(m, items=m["items"][:40])))

    def data(self):
        from .server import api, names
        e = self.e; on = lambda n: getattr(e, n, None) is not None; ask = lambda path, query="": api(e, path, parse_qs(query)); enc = lambda s: quote(s, safe="!~*'()"); out = {}
        state = ask("/api/state"); home = state.get("home"); quiet = "Open the live page to see it"
        if home: state["home"] = dict(home, lat=round(home["lat"], 1), lon=round(home["lon"], 1))
        for a in state["amber"]:
            if a["app"] == "claude": a["why"] = quiet
        out["/api/state"] = state; found = out["/api/findings"] = ask("/api/findings")
        for f in found:
            if f.get("agent"): f["agent"] = dict(f["agent"], what="")
        for part, path in (("away", "/api/away"), ("access", "/api/access"), ("ports", "/api/ports"), ("updates", "/api/updates")):
            if on(part): out[path] = ask(path)
        if on("agents"): n = ask("/api/flags", "new=1"); out["/api/flags?new=1"] = dict(n, new=[dict(what=quiet if i == 0 else "") for i in range(len(n["new"]))])
        for path in ("/api/apps", "/api/days", "/api/week", "/api/tree", "/api/blocked"): out[path] = ask(path)
        step, order = out["/api/tree"]["step"], out["/api/tree"]["order"]
        for i in range(step, min(len(order), 54), step): q = "&".join("pick=" + enc(a) for a in order[i:i + step]); out["/api/tree?" + q] = ask("/api/tree", q)
        for d in out["/api/days"][:3]: out[f"/api/day?at={d['at']}"] = ask("/api/day", f"at={d['at']}")
        apps = list(dict.fromkeys([a["app"] for a in state["amber"] + state["recent"] + out["/api/tree"]["apps"]] + [a["app"] for a in out["/api/apps"][:8]]))[:16]
        for a in apps:
            q = enc(a)
            for key, path, query in ((f"/api/app?name={q}", "/api/app", f"name={q}"), (f"/api/tree?app={q}", "/api/tree", f"app={q}"), (f"/api/sites?app={q}&days=0", "/api/sites", f"app={q}&days=0")): out[key] = ask(path, query)
        for d in names(e) if on("live") else []:
            q = enc(d); x = dict(e.live.view(d, look=False), new=[], now=state["now"], report=None, dns=e.lookups.view(d, False) if on("lookups") else None); out[f"/api/device?name={q}"] = x
            out[f"/api/device?name={q}&report=1"] = dict(x, dns=e.lookups.view(d, True) if on("lookups") else None)
        rows = ask("/api/replay"); keep = ("t", "app", "lat", "lon", "near", "cc", "city", "out", "in", "denied", "bad"); r3 = lambda n: int(float(f"{n:.2g}")) if n else 0
        replay = {k: [(r3(r[k]) if k in ("out", "in") else round(r[k], 1) if k in ("lat", "lon") else r[k]) for r in rows] for k in keep}
        last = sorted({r["t"] for r in rows})[-12:]; live = list(self.recent) or [(3 * i, dict(type="flows", t=t, items=[dict(r, ip="", host="", conns=1, first=False) for r in rows if r["t"] == t][:40])) for i, t in enumerate(last)]      # just started: the last hour from the records, three seconds apart
        host = (e.s.get("phone") or {}).get("host") or ""
        return dict(at=state["now"], api=out, live=live, replay=replay, door=f"http://{host}" if re.fullmatch(r"[A-Za-z0-9.-]+", host) else "")

    # ---- the switch ----
    def switch(self, on):
        if on:
            if not os.path.isdir(self.folder): return dict(error="Open the Shortcuts app once with iCloud Drive on, then try again.")
            self.e.s.set("lastview", True); self.good = self.clock(); self.next, self.ask = self.good + EVERY, self.good + 45
            if not self.save(): self.e.s.set("lastview", False); return dict(error="macOS did not let Mac Watcher write to iCloud Drive." if self.why == "refused" else "The page could not be saved.")
            return dict(ok=True)
        self.e.s.set("lastview", False); self.why = ""
        for k in ("lastview_at", "lastview_sent"): self.e.s.set(k, None)
        try: os.unlink(self.path); os.rmdir(os.path.dirname(self.path))
        except OSError: pass
        return dict(ok=True)

    def late(self):
        """In words, when your iPhone has been getting an old picture for hours while this Mac was awake and online."""
        if not self.on() or self.clock() - self.good < LATE: return ""
        if self.why == "page": return "The last view for your iPhone can no longer be made. An update of Mac Watcher may help"
        if self.why in ("refused", "disk"): return "The last view for your iPhone can no longer be saved to iCloud Drive"
        if not self.e.s.q("SELECT 1 FROM flows f JOIN remotes r USING(remote) WHERE f.minute>=? AND f.bin>0 AND NOT r.near LIMIT 1", self.e.now() - 600): return ""
        return "iCloud has not taken the last view for your iPhone for hours, so it shows an older one. Check that iCloud Drive is on and has space. Restarting the Mac usually helps"

    def view(self): s = self.e.s; return dict(on=self.on(), ready=os.path.isdir(self.folder), saved=s.get("lastview_at"), sent=s.get("lastview_sent"), why=self.why, late=self.late())
