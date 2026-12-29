"""Malware lists. sure=True: every entry is verified by its maker, shown red and safe to block.
sure=False: "possible" entries, only ever raised for review. Matching happens on this Mac,
so no address you visit is ever sent to a lookup service."""
import ipaddress, json, os, re, subprocess, time, urllib.request
from datetime import datetime, timezone
from bisect import bisect_right
from .geo import DATA, ROOT

DIR = os.path.join(DATA, "feeds")
FEEDS = [
    dict(id="feodo", name="Feodo Tracker", what="Live botnet control server", kind="ip", every=86400, sleeps=True,
         url="https://feodotracker.abuse.ch/downloads/ipblocklist_recommended.txt", min=0),
    dict(id="drop4", name="Spamhaus DROP", what="Network run by criminals", kind="ip", every=86400,
         url="https://www.spamhaus.org/drop/drop_v4.json", min=500),
    dict(id="drop6", name="Spamhaus DROP (IPv6)", what="Network run by criminals", kind="ip", every=86400,
         url="https://www.spamhaus.org/drop/drop_v6.json", min=20),
    dict(id="urlhaus", name="URLhaus", what="Site serving malware right now", kind="host", every=43200,
         url="https://malware-filter.gitlab.io/malware-filter/urlhaus-filter-hosts-online.txt", min=50),
    dict(id="foxsite", name="ThreatFox", what="Site used by malware", kind="host", every=43200, url="https://threatfox.abuse.ch/", min=1, fox=True),
    dict(id="foxip", name="ThreatFox addresses", what="Possible attacker control server", kind="ip", every=43200, sure=False, url="https://threatfox.abuse.ch/", min=1, fox=True),
    dict(id="c2intel", name="C2IntelFeeds", what="Possible attacker control server", kind="ip", every=43200, sure=False,
         url="https://raw.githubusercontent.com/drb-ra/C2IntelFeeds/master/feeds/IPC2s-30day.csv", min=20),
]
CIDR = re.compile(r"(?<![\w.:])((?:\d{1,3}\.){3}\d{1,3}(?:/\d{1,2})?|[0-9a-fA-F]{1,4}:[0-9a-fA-F:]+(?:/\d{1,3})?)(?![\w.:])")


def parse(text):
    nets = []
    for line in text.splitlines():
        if line.startswith(("#", ";")):
            continue
        m = CIDR.search(line)
        if m:
            try:
                nets.append(ipaddress.ip_network(m.group(1), strict=False))
            except ValueError:
                pass
    return [n for n in nets if n.is_global and n.prefixlen >= (8 if n.version == 4 else 19)]   # a broken list must not match the world


def parse_hosts(text):
    out = set()
    for line in text.splitlines():
        p = line.split("#")[0].split()
        if len(p) == 2 and p[0] in ("0.0.0.0", "127.0.0.1") and "." in p[1] and not CIDR.fullmatch(p[1]):
            out.add(p[1].lower().rstrip("."))
    return out


# ---- ThreatFox: free, but it wants a key of your own ----
FOX_KEEP = 60 * 86400


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a): return None      # the key goes to ThreatFox and nowhere else


def fox_key(path=os.path.join(ROOT, ".env")):
    """From .env, or else from the Keychain. Without one ThreatFox is simply not used."""
    try:
        with open(path) as f: key = next((l.split("=", 1)[1].strip() for l in f if l.startswith("THREATFOX_KEY=")), None)
    except OSError: return ""
    if key == "":
        try: key = subprocess.run(["/usr/bin/security", "find-generic-password", "-s", "mac-watch-threatfox", "-w"], capture_output=True, text=True, timeout=10, stdin=subprocess.DEVNULL).stdout.strip()
        except (OSError, subprocess.TimeoutExpired): pass
    return key if re.fullmatch(r"[\x21-\x7e]{20,200}", key or "") else ""


def fox_fetch(key, days):
    r = urllib.request.Request("https://threatfox-api.abuse.ch/api/v1/", data=json.dumps(dict(query="get_iocs", days=days)).encode(), headers={"Auth-Key": key, "User-Agent": "blocklist-client/1.0", "Content-Type": "application/json"})
    with urllib.request.build_opener(NoRedirect).open(r, timeout=90) as f: d = json.loads(f.read(60_000_000))
    if d.get("query_status") != "ok": raise ValueError(f"ThreatFox answered {str(d.get('query_status'))[:40]}")
    return d["data"]


def fox_lists(rows, old, now):
    """{list: text} from what was reported lately, added to what is already here. Only entries their reporter is fully sure of, and no hacked
    sites of innocent owners: a lower mark is often a big host that thousands of harmless sites share."""
    out = {}
    for name, kind in (("foxsite", "domain"), ("foxip", "ip:port")):
        seen = {}
        for l in (old.get(name) or "").splitlines():
            m = re.fullmatch(r"(?:0\.0\.0\.0 )?([\w.:-]+) # (\d{10})", l)
            if m and now - int(m[2]) < FOX_KEEP: seen[m[1]] = int(m[2])
        for r in rows:
            if r.get("ioc_type") != kind or r.get("confidence_level") != 100 or r.get("is_compromised"): continue
            x = str(r["ioc"]).lower().strip(); x = x.rsplit(":", 1)[0] if kind == "ip:port" else x.rstrip(".")
            if re.fullmatch(r"[a-z0-9_.-]+\.[a-z0-9-]{2,}" if kind == "domain" else r"\d+(?:\.\d+){3}", x): seen[x] = int(now)
        out[name] = f"# Updated: {datetime.fromtimestamp(now, timezone.utc):%Y-%m-%dT%H:%M:%SZ}\n" + "".join(f"{'0.0.0.0 ' if kind == 'domain' else ''}{x} # {t}\n" for x, t in sorted(seen.items()))
    return out


READ = {"ip": parse, "host": parse_hosts}


def dated(text):
    """When its maker last updated the list, from the list itself. None when it does not say."""
    m = re.search(r"^[#;! ]*(?:Last )?updated:\s*(\d{4}-\d\d-\d\d)[T ](\d\d:\d\d:\d\d)", text[:4000], re.I | re.M)
    if m: return int(datetime.strptime(m[1] + m[2], "%Y-%m-%d%H:%M:%S").replace(tzinfo=timezone.utc).timestamp())
    m = re.search(r'"timestamp":\s*(\d{10})\b', text[-400:]); return int(m[1]) if m else None


class Feeds:
    def __init__(self):
        self.tables, self.hosts, self.status = {4: [], 6: []}, {}, []
        os.makedirs(DIR, exist_ok=True)

    def refresh(self, fetch=True):
        nets, hosts, status, key, fox = [], {}, [], fox_key(), None
        for f in FEEDS:
            if f.get("fox") and not key: continue
            path = os.path.join(DIR, f["id"])
            age = time.time() - os.path.getmtime(path) if os.path.exists(path) else None
            err = None
            if fetch and (age is None or age > f["every"]):
                try:
                    if f.get("fox"):
                        if fox is None:
                            old = {}
                            for n in ("foxsite", "foxip"):
                                try:
                                    with open(os.path.join(DIR, n)) as fh: old[n] = fh.read()
                                except OSError: pass
                            fox = fox_lists(fox_fetch(key, 7 if age is None or age > 86400 else 2), old, time.time())
                        text = fox[f["id"]]
                    else:
                        req = urllib.request.Request(f["url"], headers={"User-Agent": "blocklist-client/1.0"})
                        text = urllib.request.urlopen(req, timeout=30).read(8_000_000).decode("utf-8", "replace")
                    if len(READ[f["kind"]](text)) < f["min"]:
                        raise ValueError("list looks incomplete, kept the previous one")
                    with open(path + ".new", "w") as out:
                        out.write(text)
                    os.replace(path + ".new", path); age = 0
                except Exception as e:
                    err = str(e)[:120]
            mine, own = [], None
            if os.path.exists(path):
                with open(path) as fh:
                    text = fh.read(); mine, own = READ[f["kind"]](text), dated(text)
            if f["kind"] == "host": hosts.update((h, f) for h in mine)
            else: nets += [(n, f) for n in mine]
            status.append(dict(id=f["id"], name=f["name"], what=f["what"], entries=len(mine), url=f["url"], sure=f.get("sure", True), own=own, sleeps=f.get("sleeps", False), stale=bool(own and time.time() - own > 14 * 86400),
                               updated=int(time.time() - age) if age is not None else None, error=err))
        t = {4: [], 6: []}
        for n, f in nets:
            t[n.version].append((int(n.network_address), int(n.broadcast_address), f["name"], f["what"], str(n), f.get("sure", True)))
        for v in t.values():
            v.sort(key=lambda r: r[0])
        self.tables, self.hosts, self.status = t, hosts, status

    def match(self, ip, host=""):
        f = self.hosts.get((host or "").lower().rstrip("."))
        if f:
            return dict(list=f["name"], what=f["what"], entry=host, sure=True)
        if not ip:
            return None
        weak = None
        a = ipaddress.ip_address(ip)
        if a.version == 6 and a.ipv4_mapped:
            a = a.ipv4_mapped
        t, n = self.tables[a.version], int(a)
        i = bisect_right(t, (n, float("inf")))
        for row in reversed(t[max(0, i - 40):i]):    # lists can nest, so look back a little
            if row[0] <= n <= row[1]:
                hit = dict(list=row[2], what=row[3], entry=row[4], sure=row[5])
                if row[5]:
                    return hit
                weak = hit
        return weak
