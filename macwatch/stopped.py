"""What the firewalls blocked, for the board. Mac Watcher never changes a firewall, and Little Snitch takes no rules from another program, so the page only says how to let a site through.
Little Snitch names every blocked try. The Mac's own firewall only says which apps it keeps other devices away from: macOS records no single refused try."""
import re, subprocess

DAYS = 30
TOOL = "/usr/libexec/ApplicationFirewall/socketfilterfw"


def mac(run=subprocess.run):
    """{on, all, apps}: the Mac's own firewall, and the apps it lets nobody connect to. None when macOS does not say."""
    try: said = [run([TOOL, "--" + w], capture_output=True, text=True, errors="replace", timeout=15) for w in ("getglobalstate", "getblockall", "listapps")]
    except (OSError, subprocess.SubprocessError): return None
    if any(r.returncode for r in said) or any(w not in r.stdout for w, r in zip(("State =", "block all", "number of apps"), said)): return None          # half an answer is none
    apps, path = [], ""
    for line in said[2].stdout.splitlines():
        m = re.match(r"\s*\d+\s*:\s*(/.*?)\s*$", line)
        if m: path = m[1]
        elif "Block incoming" in line and path: apps.append(path); path = ""
    return dict(on="State = 0" not in said[0].stdout, all="enabled" in said[1].stdout.lower().replace("disabled", ""), apps=sorted(apps))


def follow(e, look=mac):
    """Notes every change of what the Mac's own firewall blocks."""
    now = look(); had = e.s.get("mac_blocks"); e.unwalled = now is None
    if now is None: return
    if now != had: e.s.set("mac_blocks", now)
    if not had: return
    name = lambda p: e.known.name(p)
    for p in sorted(set(now["apps"]) - set(had["apps"])): e.s.event("blocked", f"The Mac's firewall now blocks other devices from {name(p)}")
    for p in sorted(set(had["apps"]) - set(now["apps"])): e.s.event("look", f"The Mac's firewall lets other devices reach {name(p)} again")
    if now["all"] != had["all"]: e.s.event("blocked" if now["all"] else "look", "The Mac's firewall now blocks all incoming connections" if now["all"] else "The Mac's firewall no longer blocks all incoming connections")


def board(e, wall):
    got = e.s.get("mac_blocks"); rows = view(e)
    if getattr(e, "unwalled", False): got = None          # an old answer is not today's
    return dict(rows=rows[:200], n=sum(r["n"] for r in rows), sites=len({r["site"] for r in rows}), pairs=len(rows), wall=wall, mac=dict(got, apps=[dict(name=e.known.name(p), path=p) for p in got["apps"]]) if got else dict(unread=True) if getattr(e, "unwalled", False) else None)


def show(app): return "Little Snitch" if app.startswith("at.obdev.littlesnitch") else app


def view(e, days=DAYS):
    """One row for each app and site, the newest first."""
    s, since, out = e.s, int(e.now()) - days * 86400, {}
    for r in s.slow("""SELECT f.app, f.remote, f.host, SUM(f.n) n, MIN(f.minute) first, MAX(f.minute) last, MAX(COALESCE(f.freed, 0)) freed, r.ip, r.org, r.cc, r.city, r.near
        FROM stops f LEFT JOIN remotes r USING(remote) WHERE f.minute>=? GROUP BY f.app, f.remote, f.host""", since):
        site = r["host"] or r["ip"] or r["remote"]; x = out.setdefault((r["app"], site), dict(app=r["app"], name=show(r["app"]), site=site, n=0, first=r["first"], last=0, org=r["org"] or "", where="" if r["near"] else ", ".join(v for v in (r["city"], r["cc"]) if v), listed=None, open=None))
        x["n"] += r["n"]; x["first"] = min(x["first"], r["first"]); x["last"] = max(x["last"], r["last"]); hit = e.feeds.match(r["ip"] or "", r["host"])
        if hit and (hit["sure"] or not x["listed"]): x["listed"] = dict(what=hit["what"], list=hit["list"], sure=hit["sure"])
        if r["freed"] > (x["open"] or 0): x["open"] = r["freed"]
    for x in out.values():          # blocked again since then: not reachable
        if x["open"] and x["open"] <= x["last"]: x["open"] = None
    return sorted(out.values(), key=lambda x: -x["last"])
