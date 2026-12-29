"""One SQLite file on this Mac. All writes go through one lock."""
import json, os, sqlite3, threading, time
from .geo import DATA

SCHEMA = """
CREATE TABLE IF NOT EXISTS flows(minute INTEGER, app TEXT, remote TEXT, port INTEGER, proto TEXT,
  bout INTEGER DEFAULT 0, bin INTEGER DEFAULT 0, conns INTEGER DEFAULT 0, denied INTEGER DEFAULT 0,
  PRIMARY KEY(minute, app, remote, port, proto)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS remotes(remote TEXT PRIMARY KEY, ip TEXT, host TEXT, cc TEXT, region TEXT, city TEXT,
  lat REAL, lon REAL, asn INTEGER, org TEXT, rtt REAL, near INTEGER DEFAULT 0, bad TEXT);
CREATE TABLE IF NOT EXISTS apps(app TEXT PRIMARY KEY, path TEXT, first INTEGER);
CREATE TABLE IF NOT EXISTS who(root TEXT, base TEXT, app TEXT, team TEXT, PRIMARY KEY(root, base)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS seen(app TEXT, kind TEXT, value TEXT, first INTEGER, PRIMARY KEY(app, kind, value)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS findings(id INTEGER PRIMARY KEY, ts INTEGER, last INTEGER, kind TEXT, level TEXT, app TEXT,
  value TEXT, remote TEXT, why TEXT, status TEXT DEFAULT 'open', notified INTEGER DEFAULT 0, UNIQUE(kind, app, value));
CREATE TABLE IF NOT EXISTS events(id INTEGER PRIMARY KEY, ts INTEGER, kind TEXT, text TEXT);
CREATE TABLE IF NOT EXISTS uses(id INTEGER PRIMARY KEY, kind TEXT, app TEXT, detail TEXT DEFAULT '', start INTEGER, end INTEGER);
CREATE TABLE IF NOT EXISTS hosts(app TEXT, remote TEXT, host TEXT, last INTEGER, PRIMARY KEY(app, remote, host)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS tools(app TEXT, tool TEXT, path TEXT, remote TEXT, first INTEGER, last INTEGER, PRIMARY KEY(app, path, remote)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS incoming(app TEXT, ip TEXT, host TEXT, port INTEGER, n INTEGER, first INTEGER, last INTEGER, PRIMARY KEY(app, ip)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS programs(path TEXT PRIMARY KEY, url TEXT, blocked INTEGER, first INTEGER, last INTEGER);
CREATE TABLE IF NOT EXISTS phone_net(device TEXT, bundle TEXT, domain TEXT, hits INTEGER, first INTEGER, last INTEGER);
CREATE TABLE IF NOT EXISTS phone_use(device TEXT, bundle TEXT, category TEXT, n INTEGER, last INTEGER);
CREATE TABLE IF NOT EXISTS phone_flow(device TEXT, day INTEGER, app TEXT, remote TEXT, host TEXT, o INTEGER, i INTEGER, first INTEGER, last INTEGER, PRIMARY KEY(device, day, app, remote)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS phone_dns(device TEXT, day INTEGER, host TEXT, n INTEGER, first INTEGER, last INTEGER, PRIMARY KEY(device, day, host)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS marks(app TEXT, remote TEXT, host TEXT, list TEXT, last INTEGER, PRIMARY KEY(app, remote, host)) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS host_name ON hosts(host);
CREATE TABLE IF NOT EXISTS beats(path TEXT, host TEXT, ts INTEGER, PRIMARY KEY(path, host, ts)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS explained(k TEXT PRIMARY KEY, text TEXT, ts INTEGER);
CREATE TABLE IF NOT EXISTS meta(k TEXT PRIMARY KEY, v TEXT);
"""


class Store:
    def __init__(self, path=None):
        path = path or os.path.join(DATA, "macwatch.db")
        if path != ":memory:":
            os.makedirs(os.path.dirname(path), exist_ok=True)
            os.chmod(os.path.dirname(path), 0o700)      # this is a browsing history: owner only
            os.close(os.open(path, os.O_CREAT | os.O_RDWR, 0o600)); os.chmod(path, 0o600)
        self.db = sqlite3.connect(path, check_same_thread=False, isolation_level=None)
        self.db.row_factory = sqlite3.Row
        self.lock = threading.RLock()
        self.db.execute("PRAGMA journal_mode=WAL"); self.db.execute("PRAGMA synchronous=NORMAL")
        self.db.executescript(SCHEMA)
        self.db.execute("PRAGMA secure_delete=ON")          # deleted means overwritten, not just forgotten
        have = [r[1] for r in self.db.execute("PRAGMA table_info(findings)")]
        for name, kind in (("notified", "INTEGER DEFAULT 0"), ("told", "INTEGER DEFAULT 0"), ("detail", "TEXT DEFAULT ''")):
            if name not in have: self.db.execute(f"ALTER TABLE findings ADD COLUMN {name} {kind}")
        # A malware mark used to sit on the address, and so on every app that used it. Now it belongs to one app and one site.
        self.db.execute("INSERT OR IGNORE INTO marks SELECT f.app, f.remote, '', r.bad, f.last FROM findings f JOIN remotes r USING(remote) WHERE f.kind='malware' AND r.bad IS NOT NULL")
        self.db.execute("UPDATE remotes SET bad=NULL WHERE bad IS NOT NULL")

    def q(self, sql, *a):
        with self.lock:
            return [dict(r) for r in self.db.execute(sql, a).fetchall()]

    def x(self, sql, *a):
        with self.lock:
            return self.db.execute(sql, a)

    def tx(self, fn):
        with self.lock:
            self.db.execute("BEGIN")
            try:
                r = fn(); self.db.execute("COMMIT"); return r
            except BaseException:
                self.db.execute("ROLLBACK"); raise

    def get(self, k, default=None):
        r = self.q("SELECT v FROM meta WHERE k=?", k)
        return json.loads(r[0]["v"]) if r else default

    def set(self, k, v):
        self.x("INSERT INTO meta VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v", k, json.dumps(v))

    def event(self, kind, text, ts=None):
        self.x("INSERT INTO events(ts,kind,text) VALUES(?,?,?)", int(ts or time.time()), kind, text)

    def prune(self, days=90):
        """Forgets everything older than 90 days. What stays: the names of your programs and their developers, and your settings."""
        now = int(time.time()); cut = now - days * 86400
        for table, col in (("flows", "minute"), ("phone_flow", "last"), ("events", "ts"), ("uses", "start"), ("hosts", "last"), ("tools", "last"), ("incoming", "last"), ("programs", "last"),
                           ("findings", "last"), ("marks", "last"), ("explained", "ts"), ("phone_net", "last"), ("phone_dns", "last"), ("phone_use", "last")): self.x(f"DELETE FROM {table} WHERE {col}<?", cut)
        self.x("DELETE FROM beats WHERE ts<?", now - 3 * 86400)
        if now - (self.get("pruned") or 0) < 86400: return
        # An address or a company goes when nothing that is left refers to it.
        self.x("DELETE FROM remotes WHERE remote NOT IN (SELECT remote FROM flows UNION SELECT remote FROM findings UNION SELECT remote FROM hosts UNION SELECT remote FROM phone_flow)")
        self.x("""DELETE FROM seen WHERE first<? AND NOT EXISTS (SELECT 1 FROM flows f JOIN remotes r USING(remote) WHERE f.app=seen.app AND (seen.kind='company' AND r.org=seen.value OR seen.kind='country' AND r.cc=seen.value))""", cut)
        self.set("aways", [w for w in self.get("aways") or [] if w[1] > cut]); self.set("away", None)
        self.set("pruned", now)
