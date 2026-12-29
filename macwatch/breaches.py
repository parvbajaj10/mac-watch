"""Did a site you use lose its users' data? The whole public list of Have I Been Pwned is fetched once a day, without a key, and compared with the sites
your apps and devices contacted, here on this Mac. Nobody learns which sites those are."""
import json, os, time, urllib.request
from datetime import datetime, timezone
from .feeds import DIR
from .lookups import group

URL, FILE = "https://haveibeenpwned.com/api/v3/breaches", os.path.join(DIR, "breaches.json")
DAY, YEAR, NEW = 86400, 365 * 86400, 30 * 86400
SKIP = ("IsFabricated", "IsSpamList", "IsRetired", "IsMalware", "IsStealerLog")      # not a break-in at that site


def fetch():
    with urllib.request.urlopen(urllib.request.Request(URL, headers={"User-Agent": "breach-list-check/1.0"}), timeout=60) as r: return json.loads(r.read(30_000_000))


def stamp(text): return int(datetime.strptime(text[:10], "%Y-%m-%d").replace(tzinfo=timezone.utc).timestamp())


def trim(rows):
    """What is needed of each breach. Raises when the answer is not the list."""
    out = []
    for b in rows:
        if not b.get("Domain") or any(b.get(k) for k in SKIP): continue
        out.append(dict(name=str(b["Name"])[:80], title=str(b.get("Title") or b["Domain"])[:80], site=group(str(b["Domain"]).lower().strip().rstrip(".")), added=stamp(b["AddedDate"]), when=stamp(b["BreachDate"]), n=int(b.get("PwnCount") or 0),
                        lost=[str(x)[:60] for x in b.get("DataClasses") or []][:30], sure=bool(b.get("IsVerified")), private=bool(b.get("IsSensitive"))))
    if len(out) < 300: raise ValueError("the list looks incomplete")
    return out


def month(t): return datetime.fromtimestamp(t, timezone.utc).strftime("%B %Y")
def words(l): return l[0] if len(l) == 1 else ", ".join(l[:-1]) + " and " + l[-1]


class Breaches:
    def __init__(self, engine, get=fetch, path=FILE):
        self.e, self.get, self.path, self.tried, self.list, self.at, self.error = engine, get, path, 0, [], 0, ""
        try:
            with open(path) as f: d = json.load(f); self.list, self.at = d["list"], d["at"]
        except (OSError, ValueError, KeyError, TypeError): pass

    def run(self, stop):
        while not stop.wait(20): self.tick()

    def tick(self):
        """A new list once a day, tried again every hour when that fails. Your sites are compared every hour, because new ones come along."""
        now = self.e.now()
        if 0 <= now - self.tried < 3600: return
        self.tried = now
        if not 0 <= now - self.at < DAY:
            try:
                got = trim(self.get()); self.list, self.at, self.error = got, int(now), ""
                with open(self.path + ".new", "w") as f: json.dump(dict(at=self.at, list=got), f)
                os.replace(self.path + ".new", self.path)
            except (OSError, ValueError, KeyError, TypeError, AttributeError) as x: self.error = type(x).__name__
        self.compare()

    def used(self):
        """{site: {who: last time}}: the apps on this Mac, and your phone and iPad."""
        out = {}
        for r in self.e.s.slow("SELECT app, host, last FROM hosts"): u = out.setdefault(group(r["host"]), {}); u[r["app"]] = max(u.get(r["app"], 0), r["last"])
        for r in self.e.s.slow("SELECT device, host, MAX(last) last FROM phone_dns GROUP BY device, host"): k = f"your {r['device']}"; u = out.setdefault(group(r["host"]), {}); u[k] = max(u.get(k, 0), r["last"])
        return out

    def compare(self):
        s, now = self.e.s, self.e.now(); told = set(s.get("breach_told") or []); new = [b for b in self.list if now - b["added"] < YEAR and b["name"] not in told]
        if not new: return
        mine = self.used()
        for b in new:
            who = mine.get(b["site"])
            if not who: continue
            told.add(b["name"]); secret = "Passwords" in b["lost"]; urgent = secret and b["sure"] and now - b["added"] < NEW; name = "A site you use" if b["private"] else b["title"]      # some names are nobody's business on a lock screen
            why = f"{name} had a data breach in {month(b['when'])}. " + ("Passwords leaked" if secret else "No passwords leaked") + ("" if b["sure"] else ", but this is not confirmed")
            detail = "\n".join([f"Site: {b['title']} ({b['site']})", f"What leaked: {words([x.lower() if i else x for i, x in enumerate(b['lost'])]) if b['lost'] else 'not known'}", f"Accounts: {b['n']:,}", f"Contacted by {words(sorted(who, key=lambda k: -who[k])[:4])}", "Source: Have I Been Pwned"])
            self.e.alert("breach", "danger" if urgent else "look", name, b["name"], why, detail=detail)
        s.set("breach_told", sorted(told))

    def known(self):
        """{site: when}, for the note at a site in the tree."""
        now = self.e.now(); return {b["site"]: month(b["when"]) for b in sorted(self.list, key=lambda b: b["when"]) if now - b["added"] < 3 * YEAR and not b["private"]}

    def view(self):
        now, mine = self.e.now(), self.used(); hit = sorted((b for b in self.list if b["site"] in mine), key=lambda b: -b["when"])
        return dict(at=self.at or None, n=len(self.list), sites=len(mine), error=self.error, stale=now - self.at > 7 * DAY, found=[dict(title="A private site" if b["private"] else b["title"], when=month(b["when"]), secret="Passwords" in b["lost"], recent=now - b["added"] < YEAR) for b in hit[:60]])
