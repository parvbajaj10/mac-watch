"""One app, or this whole Mac, as a tree: app, the programs it runs, the sites they contact, their addresses and who owns those.
Everything comes from what is already recorded here. Nothing is looked up outside."""
import bisect, json, os, re, signal, subprocess, time
from datetime import datetime, timedelta
from .apps import about, signer
from .lookups import group

PANES = {"privacy": "x-apple.systempreferences:com.apple.settings.PrivacySecurity.extension", "login": "x-apple.systempreferences:com.apple.LoginItems-Settings.extension",
         "sharing": "x-apple.systempreferences:com.apple.Sharing-Settings.extension", "firewall": "x-apple.systempreferences:com.apple.Network-Settings.extension?Firewall"}


def midnight(back=0): return int((datetime.now().replace(hour=0, minute=0, second=0, microsecond=0) - timedelta(days=back)).timestamp())
def midnight_of(t): return int(datetime.fromtimestamp(t).replace(hour=0, minute=0, second=0, microsecond=0).timestamp())
def place(r): return "Near you" if r["near"] else r["city"].split(" (")[0] if r["city"] else ""


def sites(e, app, since):
    """[site], the busiest first. A site is a main domain with its host names and addresses. Without a name it is the owner of the address."""
    s = e.s; used, newest, first, out = {}, {}, {}, {}
    for r in s.slow("SELECT remote, host FROM hosts WHERE app=? AND host<>'' ORDER BY last DESC", app): used.setdefault(r["remote"], set()).add(group(r["host"])); newest.setdefault(r["remote"], r["host"])
    def named(r): return r["host"] or (newest[r["remote"]] if len(used.get(r["remote"], ())) == 1 else "")      # traffic without a name gets one only when this app knows a single site at that address
    for r in s.slow("SELECT remote, host, MIN(first) a FROM parts WHERE app=? GROUP BY remote, host", app):
        k = group(named(r)) if named(r) else r["remote"]; first[k] = min(first.get(k, r["a"]), r["a"])
    marks = {(m["remote"], m["host"]) for m in s.q("SELECT remote, host FROM marks WHERE app=?", app)}
    for r in s.slow("""SELECT f.remote, f.port, f.host, f.tool, SUM(f.o) o, SUM(f.i) i, SUM(f.d) d, MAX(f.last) last, r.ip, r.cc, r.city, r.org, r.near, r.lat, r.lon FROM parts f JOIN remotes r USING(remote)
            WHERE f.app=? AND f.slot>=? GROUP BY f.remote, f.port, f.host, f.tool""", app, since):
        host = named(r); name = group(host) if host else r["org"] or r["ip"] or r["remote"]; tool = "" if r["tool"] == app else r["tool"]
        x = out.setdefault((tool, name), dict(site=name, tool=tool, o=0, i=0, d=0, last=0, first=None, bad=False, named=bool(host), org=r["org"] or "", place=place(r), cc="" if r["near"] else r["cc"] or "", hosts={}, top=-1))
        for k in "oid": x[k] += r[k]
        n = r["o"] + r["i"]; x["last"] = max(x["last"], r["last"]); k = name if host else r["remote"]; x["first"] = min(x["first"] or 1 << 40, first.get(k, r["last"]))
        if n > x["top"]: x.update(top=n, lat=None if r["near"] else r["lat"], lon=r["lon"], org=r["org"] or "", place=place(r), cc="" if r["near"] else r["cc"] or "")
        bad = bool((r["remote"], "") in marks or (r["remote"], host) in marks or (e.feeds.match(r["ip"] or "", host) or {}).get("sure")); x["bad"] |= bad
        h = x["hosts"].setdefault(host or r["ip"] or r["remote"], dict(host=host or r["ip"] or r["remote"], n=0, bad=False, at=[])); h["n"] += n; h["bad"] |= bad
        h["at"].append(dict(ip=r["ip"] or r["remote"], port=r["port"], org=r["org"] or "", place=place(r), cc="" if r["near"] else r["cc"] or "", n=n, last=r["last"], d=r["d"]))
    for x in out.values():
        del x["top"]; x["hosts"] = sorted(x["hosts"].values(), key=lambda h: -h["n"])
        for h in x["hosts"]: h["at"].sort(key=lambda a: -a["n"])
    return sorted(out.values(), key=lambda x: (-x["bad"], -(x["o"] + x["i"])))


def chains(e):
    """{program: [who started it, step by step], the latest first}"""
    out = {}
    for r in e.s.slow("SELECT leaf, via FROM chains ORDER BY last DESC"): out.setdefault(r["leaf"], []).append(r["via"].split(" > "))
    return out


def between(ways, app, tool):
    """The steps from an app to a program it runs, without those two."""
    for via in ways.get(tool, ()):
        if app in via: return via[len(via) - via[::-1].index(app):][:5]
    return []


def users(e):
    """{site: apps on this Mac that contacted it in the last month}. Added up again every minute at most."""
    at, got = getattr(e, "site_users", (0, {}))
    if time.time() - at > 60:
        got = {}
        for r in e.s.slow("SELECT DISTINCT app, host FROM hosts WHERE last>=?", int(time.time()) - 30 * 86400): got.setdefault(group(r["host"]), set()).add(r["app"])
        e.site_users = (time.time(), got)
    return got


def slim(x, day, who, broken={}):
    """One site, as the drawing needs it."""
    return dict({k: x[k] for k in ("site", "o", "i", "d", "last", "first", "bad", "org", "place", "cc", "lat", "lon", "named")}, new=x["first"] >= day, others=max(0, len(who.get(x["site"], ())) - 1), ip=x["hosts"][0]["at"][0]["ip"], port=x["hosts"][0]["at"][0]["port"], names=len(x["hosts"]), breach=broken.get(x["site"], ""))


STEP = 9          # apps in one view of the tree
def view(e, app=None, days=0, pick=()):
    """The tree of one app, or of today's apps, nine at a time: blocked ones first, then those with an open card, then the busiest.
    order names them all. The page asks for the next nine by name, so nobody slips through while the amounts change."""
    day = midnight(); since = midnight(days); who = users(e); broken = e.breaches.known() if getattr(e, "breaches", None) else {}
    if app:
        if not e.s.q("SELECT 1 FROM apps WHERE app=?", app): return None
        rows = [dict(slim(x, day, who, broken), tool=x["tool"]) for x in sites(e, app, since)]
        ways, base = chains(e), e.known.base(app); via = {t: b for t in {x["tool"] for x in rows} - {""} if (b := between(ways, base, t))}
        return dict(app=app, o=sum(x["o"] for x in rows), i=sum(x["i"] for x in rows), sites=rows[:60], n=len(rows), via=via)
    apps = e.s.slow("""SELECT app, SUM(bout) o, SUM(bin) i, SUM(denied) d, MAX(minute) last FROM flows WHERE minute>=? GROUP BY +app HAVING o+i+d>0
        ORDER BY d>0 DESC, EXISTS(SELECT 1 FROM findings g WHERE g.app=flows.app AND g.status='open') DESC, o+i DESC, app""", since); order = [a["app"] for a in apps]; by = {a["app"]: a for a in apps}; apps = [by[n] for n in (pick or order[:STEP]) if n in by]
    for a in apps:
        rows = sites(e, a["app"], since); a.update(sites=[slim(x, day, who, broken) for x in rows[:4]], n=len(rows))
    return dict(app=None, apps=apps, step=STEP, order=order)


def bundle(path):
    m = re.match(r"(/.+?\.app)(?:/|$)", path or ""); return m[1] if m else path or ""


def pids(path, look=lambda: subprocess.run(["/bin/ps", "-axo", "pid=,uid=,comm="], capture_output=True, text=True, errors="replace", timeout=10).stdout):
    """Processes of this account that run from this app or file."""
    root, out = bundle(path), []
    if not root.startswith("/") or root in ("/", "/Applications"): return out
    for l in look().splitlines():
        p = l.split(None, 2)
        if len(p) == 3 and int(p[1]) == os.getuid() and int(p[0]) not in (os.getpid(), os.getppid()) and (p[2] == root or p[2].startswith(root + "/")): out.append(int(p[0]))
    return out


def about_app(e, app):
    """Everything this Mac knows about one app."""
    s = e.s; r = s.q("SELECT * FROM apps WHERE app=?", app)
    if not r: return None
    path, day, base = r[0]["path"] or "", midnight(), e.known.base(app); mine = lambda n: n.lower() in (app.lower(), base.lower()); kind, line = signer(path)
    acc, extra = getattr(e, "access", None), getattr(e, "extra", None); start = []
    for p, args in (s.get("startup") or {}).items():      # by place and name: checking every signature here would take seconds
        first = args[0] if isinstance(args, list) and args else str(args); root = bundle(path)
        if root.endswith(".app") and first.startswith(root + "/") or mine(os.path.basename(bundle(first)).replace(".app", "")) or first == path: start.append(os.path.basename(p)[:-6])
    may = {}
    for k, v in ((acc and acc.permissions) or {}).items():
        for x in v:
            if mine(x["app"]): may[k] = min(may.get(k) or x["since"] or 0, x["since"] or 0)      # macOS may keep the same permission twice
    may = [dict(what=k, since=v) for k, v in sorted(may.items())]; seen = s.slow("SELECT MIN(minute) a FROM flows WHERE app=?", app)[0]["a"]
    found = s.q("SELECT id, ts, last, level, why, status FROM findings WHERE lower(app) IN (?,?) ORDER BY status='open' DESC, last DESC LIMIT 30", app.lower(), base.lower())
    like = re.sub(r"([\\%_])", r"\\\1", app) + " %"; log = s.q(r"SELECT ts, kind, text FROM events WHERE text LIKE ? ESCAPE '\' ORDER BY id DESC LIMIT 60", like)
    tot = s.q("SELECT COALESCE(SUM(bout),0) o, COALESCE(SUM(bin),0) i, COALESCE(SUM(denied),0) d, COUNT(DISTINCT remote) r FROM flows WHERE app=? AND minute>=?", app, day)[0]
    past, starts_at = {}, [midnight(13 - i) for i in range(14)]          # not every day has 24 hours
    for x in s.slow("SELECT minute/900*900 at, SUM(bout) o FROM flows WHERE app=? AND minute>=? GROUP BY 1", app, starts_at[0]): k = bisect.bisect_right(starts_at, x["at"]) - 1; past[k] = past.get(k, 0) + x["o"]
    by = next((v for v in chains(e).get(base, ()) if v != [base]), []); via = {r["tool"]: between(chains(e), base, r["tool"]) for r in s.slow("SELECT DISTINCT tool FROM tools WHERE app=?", app)}
    return dict(agent=bool(app.lower() == "claude" and getattr(e, "agents", None) and s.q("SELECT 1 FROM agent_sessions LIMIT 1")), by=by, via={k: v for k, v in via.items() if v}, app=app, about=about(app, path), path=path.replace(os.path.expanduser("~"), "~", 1), kind=kind, signer=line, first=min(r[0]["first"] or 1 << 40, seen or 1 << 40), totals=tot, days=[dict(at=midnight(13 - i), o=past.get(i, 0)) for i in range(14)],
                where=s.q("""SELECT CASE WHEN r.near THEN '~near' ELSE r.cc END cc, SUM(f.bout) o, SUM(f.bin) i FROM flows f JOIN remotes r USING(remote) WHERE f.app=? AND f.minute>=? AND (r.near OR r.cc<>'') GROUP BY 1 HAVING SUM(f.bout)>0 ORDER BY o DESC LIMIT 7""", app, day),
                bins=s.q("SELECT (minute-?)/600 b, SUM(bout) o, SUM(bin) i, SUM(denied) d FROM flows WHERE app=? AND minute>=? GROUP BY b", day, app, day),
                may=may, typing=bool(extra and any(mine(t) for t in getattr(extra, "typing", []))), ports=next((o["ports"] for o in getattr(acc, "openers", None) or [] if mine(o["app"])), ""), starts=sorted(set(start)),
                found=found, log=[x for x in log if x["kind"] != "learn"][:24], there=os.path.exists(bundle(path)) if path.startswith("/") else False, urgent=any(f["status"] == "open" and f["level"] == "danger" for f in found), day=day, now=int(time.time()))


def act(e, what, app="", run=subprocess.run, kill=os.kill, find=pids):
    """The few things a button may do. Each works only on an app this Mac recorded, and quitting only while it has an urgent finding."""
    if what in PANES: run(["/usr/bin/open", PANES[what]], capture_output=True, timeout=20); return dict(ok=True)
    if what not in ("finder", "quit"): return None
    r = e.s.q("SELECT path FROM apps WHERE app=?", app); path = r[0]["path"] if r else ""
    if not path or not path.startswith("/"): return dict(error="Its file is not known.")
    if what == "finder":
        if not os.path.exists(bundle(path)): return dict(error="Its file is no longer there.")
        run(["/usr/bin/open", "-R", bundle(path)], capture_output=True, timeout=20); return dict(ok=True)
    if what == "quit":
        d = about_app(e, app)
        if not d["urgent"] or d["kind"] == "apple": return dict(error="Only an app with an urgent finding can be quit from here.")
        n = find(path)
        for p in n:
            try: kill(p, signal.SIGTERM)
            except ProcessLookupError: pass
        return dict(ok=True, n=len(n)) if n else dict(error="It is not running.")
