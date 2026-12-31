"""Offline IP lookup. Build once from the DB-IP Lite CSVs, then every lookup is a
binary search in a memory-mapped file: nothing is ever sent to a location service."""
import csv, gzip, ipaddress, json, math, mmap, os, shutil, socket, struct, sys
from array import array
from bisect import bisect_right

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DATA = os.environ.get("MAC_WATCH_DATA") or os.path.join(ROOT, "data")
GEO = os.path.join(DATA, "geo")


def _num(s):
    if ":" in s:
        hi, lo = struct.unpack("!QQ", socket.inet_pton(socket.AF_INET6, s))
        return 6, hi, lo
    return 4, struct.unpack("!I", socket.inet_pton(socket.AF_INET, s))[0], 0


def _build(src, name, row_value):
    """Writes <name>4.s/.v and <name>6.s/.v (sorted range starts, value index) and <name>.txt/.o (values)."""
    values, index = [], {}
    s4, v4, s6, v6 = array("I"), array("I"), array("Q"), array("I")
    odd = gaps = 0
    prev = {4: None, 6: None}
    with gzip.open(src, "rt", encoding="utf-8", newline="") as f:
        for row in csv.reader(f):
            fam, start, lo = _num(row[0])
            _, end, _ = _num(row[1])
            val = row_value(row)
            i = index.get(val)
            if i is None:
                i = index[val] = len(values)
                values.append(val)
            s, v = (s4, v4) if fam == 4 else (s6, v6)
            if fam == 6 and lo:
                odd += 1          # boundary finer than a /64: keep the first owner of that /64
                if s and s[-1] == start:
                    continue
            p = prev[fam]
            if p is not None and start > p + 1:
                gaps += 1         # hole in the source: mark as unknown rather than guess
                s.append(p + 1); v.append(0xFFFFFFFF)
            s.append(start); v.append(i)
            prev[fam] = end
    for fam in (4, 6):
        p = prev[fam]
        top = 0xFFFFFFFF if fam == 4 else 0xFFFFFFFFFFFFFFFF
        if p is not None and p < top:
            s, v = (s4, v4) if fam == 4 else (s6, v6)
            s.append(p + 1); v.append(0xFFFFFFFF)
    os.makedirs(GEO, exist_ok=True)
    for fn, a in ((name + "4.s", s4), (name + "4.v", v4), (name + "6.s", s6), (name + "6.v", v6)):
        with open(os.path.join(GEO, fn), "wb") as f:
            a.tofile(f)
    offsets, pos = array("I"), 0
    with open(os.path.join(GEO, name + ".txt"), "wb") as f:
        for val in values:
            line = json.dumps(val, ensure_ascii=False, separators=(",", ":")).encode()
            offsets.append(pos); f.write(line); pos += len(line)
    offsets.append(pos)
    with open(os.path.join(GEO, name + ".o"), "wb") as f:
        offsets.tofile(f)
    for s in (s4, s6):
        assert all(s[i] < s[i + 1] for i in range(0, len(s) - 1)), name + ": starts not sorted"
    print(f"{name}: {len(s4):,} v4 and {len(s6):,} v6 ranges, {len(values):,} values, {gaps:,} holes, {odd} sub-/64")


def build_city(new=False):
    _build(os.path.join(DATA, "raw", "city.part" if new else "city.csv.gz"), "city",
           lambda r: (r[3], r[4], r[5], float(r[6] or 0), float(r[7] or 0)))


def build_asn(new=False):
    _build(os.path.join(DATA, "raw", "asn.part" if new else "asn.csv.gz"), "asn", lambda r: (int(r[2]), r[3]))


class _Table:
    def __init__(self, name):
        def m(fn, code):
            with open(os.path.join(GEO, fn), "rb") as f:
                return memoryview(mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ)).cast(code)
        self.t = {4: (m(name + "4.s", "I"), m(name + "4.v", "I")), 6: (m(name + "6.s", "Q"), m(name + "6.v", "I"))}
        self.offsets, self.text = m(name + ".o", "I"), m(name + ".txt", "B")

    def value(self, i):
        return json.loads(bytes(self.text[self.offsets[i]:self.offsets[i + 1]]))

    def get(self, ip):
        fam, n, _ = _num(ip)
        s, v = self.t[fam]
        i = bisect_right(s, n) - 1
        if i < 0 or v[i] == 0xFFFFFFFF:
            return None
        return self.value(v[i])


class Geo:
    def __init__(self):
        self.city, self.asn = _Table("city"), _Table("asn")

    def name(self, lat, lon):
        """The city at a place, from the same list. Its twelve nearest entries vote, the closer the stronger, so one odd entry does not decide."""
        near = []
        for i in range(len(self.city.offsets) - 1):
            v = self.city.value(i)
            if v[0] != "ZZ" and v[2] and v[3] is not None and abs(v[3] - lat) < .7: near.append((km(lat, lon, v[3], v[4]), v[2].split(" (")[0]))
        votes = {}
        for d, n in sorted(near)[:12]:
            if d < 60: votes[n] = votes.get(n, 0) + 1 / (d + .5)
        return max(votes, key=votes.get) if votes else ""

    def lookup(self, ip):
        a = ipaddress.ip_address(ip)
        if a.version == 6 and a.ipv4_mapped:
            ip = str(a.ipv4_mapped)
        c, n = self.city.get(ip), self.asn.get(ip)
        out = {"cc": "", "region": "", "city": "", "lat": None, "lon": None, "asn": 0, "org": ""}
        if c and c[0] != "ZZ":
            out.update(cc=c[0], region=c[1], city=c[2], lat=c[3], lon=c[4])
        if n:
            out.update(asn=n[0], org=n[1])
        return out


def km(lat1, lon1, lat2, lon2):
    p1, p2 = math.radians(lat1), math.radians(lat2)
    h = math.sin((p2 - p1) / 2) ** 2 + math.cos(p1) * math.cos(p2) * math.sin(math.radians(lon2 - lon1) / 2) ** 2
    return 2 * 6371 * math.asin(min(1, math.sqrt(h)))


def possible(distance_km, rtt_ms, slack_km=300):
    """Light in fibre covers about 100 km per ms of round trip. A reply faster than that
    proves the server is nearer than the database says (a shared 'anycast' address)."""
    return distance_km <= rtt_ms * 100 + slack_km


def zone_coords(tz):
    def dms(s):
        sign = -1 if s[0] == "-" else 1
        d = s[1:]
        k = 2 if len(d) in (4, 6) else 3
        return sign * (int(d[:k]) + int(d[k:k + 2]) / 60 + (int(d[k + 2:]) / 3600 if len(d) > k + 2 else 0))
    with open("/usr/share/zoneinfo/zone.tab") as f:
        for line in f:
            p = line.rstrip("\n").split("\t")
            if len(p) > 2 and p[2] == tz:
                c = p[1]
                j = max(c.rfind("+"), c.rfind("-"))
                return p[0], dms(c[:j]), dms(c[j:])
    return None


def land(step=0.8):
    """Dots on land from Natural Earth 110m, one row per latitude, even spacing on the sphere."""
    with open(os.path.join(DATA, "raw", "land-110m.json")) as f:
        topo = json.load(f)
    sx, sy = topo["transform"]["scale"]; tx, ty = topo["transform"]["translate"]
    arcs = []
    for a in topo["arcs"]:
        x = y = 0; pts = []
        for dx, dy in a:
            x += dx; y += dy
            pts.append((x * sx + tx, y * sy + ty))
        arcs.append(pts)
    edges = []
    def polys(g):
        if g["type"] == "GeometryCollection":
            for s in g["geometries"]: yield from polys(s)
        elif g["type"] == "Polygon": yield g["arcs"]
        else: yield from g["arcs"]
    for poly in polys(topo["objects"]["land"]):
        for ring in poly:
            pts = []
            for i in ring:
                seg = arcs[i] if i >= 0 else arcs[~i][::-1]
                pts += seg if not pts else seg[1:]
            edges += [(p, q) for p, q in zip(pts, pts[1:] + pts[:1]) if p[1] != q[1]]
    def row(lat):
        return sorted(p[0] + (lat - p[1]) * (q[0] - p[0]) / (q[1] - p[1])
                      for p, q in edges if (p[1] > lat) != (q[1] > lat))
    return row, step


def build_land():
    row, step = land()
    out = array("h"); lat = -88 + 0.013
    while lat < 86:
        xs = row(lat)
        n = max(1, round(360 * math.cos(math.radians(lat)) / step))
        for k in range(n):
            lon = -180 + 360 * k / n + 0.0071
            if bisect_right(xs, lon) % 2:
                out.append(round(lon * 100)); out.append(round(lat * 100))
        lat += step
    with open(os.path.join(ROOT, "web", "land.bin"), "wb") as f:
        out.tofile(f)
    print(f"land: {len(out) // 2:,} dots")


def build_countries():
    """Which country each land dot belongs to: the country of the nearest known place."""
    t, cells, seen = _Table("city"), {}, set()
    for i in range(len(t.offsets) - 1):
        v = t.value(i)
        k = (round(v[3], 1), round(v[4], 1), v[0])
        if v[0] != "ZZ" and k not in seen:
            seen.add(k); cells.setdefault((int(v[3] // 4), int(v[4] // 4)), []).append((v[3], v[4], v[0]))
    a = array("h")
    p = os.path.join(ROOT, "web", "land.bin")
    with open(p, "rb") as f: a.fromfile(f, os.path.getsize(p) // 2)
    out = []
    for j in range(0, len(a), 2):
        lon, lat = a[j] / 100, a[j + 1] / 100
        y, x, best = int(lat // 4), int(lon // 4), None
        for r in range(1, 8):
            near = [c for dy in range(-r, r + 1) for dx in range(-r, r + 1) for c in cells.get((y + dy, (x + dx + 45) % 90 - 45), ())]
            if near:
                k = math.cos(math.radians(lat)) ** 2
                best = min(near, key=lambda c: (c[0] - lat) ** 2 + k * ((c[1] - lon + 180) % 360 - 180) ** 2)[2]; break
        out.append("AQ" if lat < -60 else best or "  ")
    with open(os.path.join(ROOT, "web", "land.txt"), "w") as f:
        f.write("".join(out))
    print("countries on the map:", len(set(out)))


def build(new=False):
    """new: from the .part files just downloaded. Everything is written next to the old files and swapped at the end, because the running app is reading those."""
    global GEO
    from multiprocessing import get_context
    final, raw = GEO, os.path.join(DATA, "raw"); GEO = final + ".new"; shutil.rmtree(GEO, ignore_errors=True); os.makedirs(GEO)
    redraw = not new and os.path.exists(os.path.join(raw, "land-110m.json"))      # the map outline comes with the code and hardly ever changes
    jobs = [get_context("fork").Process(target=f, args=a) for f, a in ([(build_land, ())] if redraw else []) + [(build_asn, (new,)), (build_city, (new,))]]
    [j.start() for j in jobs]; [j.join() for j in jobs]
    if any(j.exitcode for j in jobs): sys.exit(1)
    if redraw: build_countries()
    os.makedirs(final, exist_ok=True)
    for f in os.listdir(GEO): os.replace(os.path.join(GEO, f), os.path.join(final, f))
    os.rmdir(GEO); GEO = final
    for n in ("asn", "city") if new else (): os.replace(os.path.join(raw, n + ".part"), os.path.join(raw, n + ".csv.gz"))


if __name__ == "__main__": build("new" in sys.argv[1:])
