"""What this Mac did while nobody was using it."""
import ctypes, time
from .access import DOORS

LONG = 1800           # shorter breaks are not worth a report


def idle():
    """Seconds since the last key press or mouse move. Only the time, never which key. Needs no permission."""
    f = ctypes.CDLL("/System/Library/Frameworks/CoreGraphics.framework/CoreGraphics").CGEventSourceSecondsSinceLastEventType
    f.argtypes, f.restype = [ctypes.c_int32, ctypes.c_uint32], ctypes.c_double
    return f(1, 0xFFFFFFFF)


class Away:
    def __init__(self, engine):
        self.e, self.active, self.prev = engine, engine.now(), None

    def tick(self, quiet=None):
        quiet, now = idle() if quiet is None else quiet, self.e.now()
        # The counter only falls when somebody touches the Mac. Its value alone is not enough, because it can stand still during sleep.
        if self.prev is not None and quiet < self.prev:
            if now - quiet - self.active >= LONG: self.e.s.set("aways", (self.e.s.get("aways") or [])[-9:] + [[int(self.active), int(now - quiet)]])
            self.active = now - quiet
        self.prev = quiet

    def view(self):
        """The latest break, and the longest one of the last day: a lunch must not hide the night."""
        now = self.e.now(); was = [w for w in self.e.s.get("aways") or [] if now - w[1] < 86400]
        if now - self.active >= LONG: was.append([int(self.active), int(now), True])
        pick = [was[-1]] if was else []
        if was and (top := max(was, key=lambda w: w[1] - w[0])) is not was[-1]: pick.append(top)
        return [report(self.e.s, *w) for w in pick]


def report(s, start, end, still=False):
    a, z = start // 60 * 60 + 60, end // 60 * 60       # whole minutes inside the break, so your own last clicks do not count
    t = s.q("SELECT COALESCE(SUM(bout),0) o, COALESCE(SUM(bin),0) i, COUNT(DISTINCT minute) m FROM flows WHERE minute>=? AND minute<?", a, z)[0]
    used = s.q("SELECT DISTINCT kind, app, detail FROM uses WHERE start<? AND (end IS NULL OR end>=?)", z, a)      # also what was already going on when you left
    remote = [f"{u['detail']} through {u['app']}" for u in used if u["kind"] == "remote"]; known = {u["detail"] for u in used if u["kind"] == "remote"}
    # Visits shorter than our own look every 10 seconds still show up in Little Snitch's log.
    for r in s.q("SELECT ip, host, port FROM incoming WHERE last>=? AND last<? AND port IN (22,5900,3283)", a, z):
        if r["ip"] not in known: remote.append(f"{r['host'] or r['ip']} through {DOORS[r['port']]}")
    return dict(start=start, end=end, still=still, sent=t["o"], received=t["i"], minutes=t["m"],
                apps=s.q("SELECT app, SUM(bout) o FROM flows WHERE minute>=? AND minute<? GROUP BY +app HAVING o>0 ORDER BY o DESC LIMIT 3", a, z),
                remote=remote,
                sensors=[f"{u['app']} used the {u['kind']}" for u in used if u["kind"] not in ("remote", "location")],
                found=s.q("SELECT COUNT(*) n FROM findings WHERE ts>=? AND ts<?", a, z)[0]["n"])
