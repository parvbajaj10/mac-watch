"""An iPhone or iPad's own view, from Apple's App Privacy Report. The live view is in live.py; this
adds the days before, from what that device recorded itself: which app contacted which site, up to 7 days back."""
import json, time
from datetime import datetime

LIMIT = 40_000_000
NAMES = {"com.apple.mobilesafari": "Safari", "com.apple.WebKit.Networking": "Safari", "net.whatsapp.WhatsApp": "WhatsApp", "com.burbn.instagram": "Instagram", "com.atebits.Tweetie2": "X", "ph.telegra.Telegraph": "Telegram",
         "com.google.ios.youtube": "YouTube", "com.toyopagroup.picaboo": "Snapchat", "com.zhiliaoapp.musically": "TikTok", "com.hammerandchisel.discord": "Discord", "com.tinyspeck.chatlyio": "Slack", "com.google.chrome.ios": "Chrome",
         "com.apple.mobilemail": "Mail", "com.apple.MobileSMS": "Messages", "com.apple.Maps": "Maps", "com.apple.AppStore": "App Store", "com.apple.weather": "Weather", "com.apple.camera": "Camera", "com.apple.mobileslideshow": "Photos",
         "com.google.Maps": "Google Maps", "com.google.Gmail": "Gmail", "com.spotify.client": "Spotify", "com.facebook.Facebook": "Facebook", "com.facebook.Messenger": "Messenger", "com.openai.chat": "ChatGPT", "com.anthropic.claude": "Claude"}
KINDS = {"camera": "camera", "microphone": "microphone", "location": "location", "contacts": "contacts", "photos": "photos", "mediaLibrary": "media library", "screenRecording": "screen recording"}


def app(bundle):
    if bundle in NAMES: return NAMES[bundle]
    last = [p for p in bundle.split(".") if p][-1:] or ["Unknown app"]
    return last[0][:40].replace("-", " ").strip().capitalize() if last[0].islower() else last[0][:40]


def stamp(text): return int(datetime.strptime(text[:19] + text[-6:].replace(":", ""), "%Y-%m-%dT%H:%M:%S%z").timestamp()) if text[-1:] != "Z" else int(datetime.strptime(text[:19] + "+0000", "%Y-%m-%dT%H:%M:%S%z").timestamp())


def read(raw):
    """(network, sensors) from the exported file: one JSON object per line."""
    net, use = {}, {}
    for line in raw.decode("utf-8", "replace").splitlines():
        try:
            r = json.loads(line)
            if r.get("type") == "networkActivity":
                k = (str(r["bundleID"])[:150], str(r["domain"]).lower().rstrip(".")[:253]); t = stamp(r["timeStamp"]); n = net.setdefault(k, [0, t, t])
                n[0] += max(0, int(r.get("hits") or 0)); n[1] = min(n[1], stamp(r.get("firstTimeStamp") or r["timeStamp"])); n[2] = max(n[2], t)
            elif r.get("type") == "access" and r.get("kind") != "intervalEnd":
                k = (str(r["accessor"]["identifier"])[:150], str(r["category"])[:40]); t = stamp(r["timeStamp"]); u = use.setdefault(k, [0, t]); u[0] += 1; u[1] = max(u[1], t)
        except (ValueError, KeyError, TypeError, AttributeError): continue
    return net, use


def save(e, device, raw):
    net, use = read(raw)
    if not net and not use: return dict(error="That is not an App Privacy Report. Export it again from Settings, Privacy & Security, App Privacy Report.")
    s = e.s
    def work():
        s.x("DELETE FROM phone_net WHERE device=?", device); s.x("DELETE FROM phone_use WHERE device=?", device)      # each report replaces the last one
        for (b, d), (n, a, z) in net.items(): s.x("INSERT INTO phone_net VALUES(?,?,?,?,?,?)", device, b, d, n, a, z)
        for (b, c), (n, z) in use.items(): s.x("INSERT INTO phone_use VALUES(?,?,?,?,?)", device, b, c, n, z)
    with e.lock: s.tx(work)
    s.set("report:" + device, int(time.time())); bad = 0
    for (b, d), (n, a, z) in net.items():
        hit = e.feeds.match("", d)
        if hit: bad += 1; e.alert("malware-phone", "danger", app(b), f"{device}|{d}", f"{app(b)} on your {device} contacted {d}: {hit['what'].lower()}, listed by {hit['list']}")
    return dict(ok=True, sites=len(net), bad=bad)


def view(e, device):
    """The same shape as the Mac's own page. Sites are placed only when this Mac already knows their address, so no name is ever looked up outside."""
    s, at = e.s, e.s.get("report:" + device)
    if not at: return dict(device=device, at=None)
    rows = s.q("""SELECT p.bundle, p.domain, p.hits, p.last, (SELECT remote FROM hosts h WHERE h.host=p.domain ORDER BY h.last DESC LIMIT 1) remote FROM phone_net p WHERE device=? ORDER BY hits DESC""", device)
    known = {r["remote"]: r for r in s.q("SELECT remote, cc, city, lat, lon, near, org FROM remotes WHERE lat IS NOT NULL")}
    apps, where, places, placed = {}, {}, {}, 0
    for r in rows:
        a = apps.setdefault(app(r["bundle"]), dict(app=app(r["bundle"]), hits=0, sites=[])); a["hits"] += r["hits"]; bad = e.feeds.match("", r["domain"])
        if len(a["sites"]) < 25: a["sites"].append(dict(site=r["domain"], hits=r["hits"], last=r["last"], bad=bool(bad)))
        p = known.get(r["remote"])
        if not p: continue
        placed += 1; cc = "~near" if p["near"] else p["cc"]
        if cc: where[cc] = where.get(cc, 0) + r["hits"]
        if not p["near"]:
            q = places.setdefault((p["lat"], p["lon"]), dict(lat=p["lat"], lon=p["lon"], cc=p["cc"], city=p["city"], org=p["org"], hits=0, bad=False, apps=[])); q["hits"] += r["hits"]; q["bad"] |= bool(bad)
            if a["app"] not in q["apps"] and len(q["apps"]) < 4: q["apps"].append(a["app"])
    use = [dict(app=app(u["bundle"]), kind=KINDS.get(u["category"], u["category"]), n=u["n"], last=u["last"]) for u in s.q("SELECT * FROM phone_use WHERE device=? ORDER BY last DESC LIMIT 60", device)]
    span = s.q("SELECT MIN(first) a, MAX(last) z FROM phone_net WHERE device=?", device)[0]
    recent = [dict(t=r["last"], app=app(r["bundle"]), site=r["domain"], bad=bool(e.feeds.match("", r["domain"]))) for r in sorted(rows, key=lambda r: -r["last"])[:9]]
    return dict(device=device, at=at, recent=recent, bad=sum(bool(e.feeds.match("", r["domain"])) for r in rows), start=span["a"], end=span["z"], sites=len({r["domain"] for r in rows}), hits=sum(r["hits"] for r in rows), placed=placed, total=len(rows),
                apps=sorted(apps.values(), key=lambda a: -a["hits"]), where=[dict(cc=k, hits=v) for k, v in sorted(where.items(), key=lambda x: -x[1])[:7]], places=sorted(places.values(), key=lambda p: -p["hits"])[:60], use=use)
