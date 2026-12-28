"""Malware lists. sure=True: every entry is verified by its maker, shown red and safe to block.
sure=False: "possible" entries, only ever raised for review. Matching happens on this Mac,
so no address you visit is ever sent to a lookup service."""
import ipaddress, json, os, re, time, urllib.request
from bisect import bisect_right
from .geo import DATA

DIR = os.path.join(DATA, "feeds")
FEEDS = [
    dict(id="feodo", name="Feodo Tracker", what="Live botnet control server", kind="ip", every=3600,
         url="https://feodotracker.abuse.ch/downloads/ipblocklist_recommended.txt", min=0),
    dict(id="drop4", name="Spamhaus DROP", what="Network run by criminals", kind="ip", every=86400,
         url="https://www.spamhaus.org/drop/drop_v4.json", min=500),
    dict(id="drop6", name="Spamhaus DROP (IPv6)", what="Network run by criminals", kind="ip", every=86400,
         url="https://www.spamhaus.org/drop/drop_v6.json", min=20),
    dict(id="urlhaus", name="URLhaus", what="Site serving malware right now", kind="host", every=43200,
         url="https://malware-filter.gitlab.io/malware-filter/urlhaus-filter-hosts-online.txt", min=50),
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


READ = {"ip": parse, "host": parse_hosts}


class Feeds:
    def __init__(self):
        self.tables, self.hosts, self.status = {4: [], 6: []}, {}, []
        os.makedirs(DIR, exist_ok=True)

    def refresh(self, fetch=True):
        nets, hosts, status = [], {}, []
        for f in FEEDS:
            path = os.path.join(DIR, f["id"])
            age = time.time() - os.path.getmtime(path) if os.path.exists(path) else None
            err = None
            if fetch and (age is None or age > f["every"]):
                try:
                    req = urllib.request.Request(f["url"], headers={"User-Agent": "blocklist-client/1.0"})
                    text = urllib.request.urlopen(req, timeout=30).read(8_000_000).decode("utf-8", "replace")
                    if len(READ[f["kind"]](text)) < f["min"]:
                        raise ValueError("list looks incomplete, kept the previous one")
                    with open(path + ".new", "w") as out:
                        out.write(text)
                    os.replace(path + ".new", path); age = 0
                except Exception as e:
                    err = str(e)[:120]
            mine = []
            if os.path.exists(path):
                with open(path) as fh:
                    mine = READ[f["kind"]](fh.read())
            if f["kind"] == "host": hosts.update((h, f) for h in mine)
            else: nets += [(n, f) for n in mine]
            status.append(dict(id=f["id"], name=f["name"], what=f["what"], entries=len(mine), url=f["url"], sure=f.get("sure", True),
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
