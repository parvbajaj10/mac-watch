"""One SQLite file on this Mac. All writes go through one lock."""
import glob, json, os, shutil, sqlite3, threading, time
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
CREATE TABLE IF NOT EXISTS parts(app TEXT, slot INTEGER, remote TEXT, port INTEGER, host TEXT, tool TEXT, o INTEGER, i INTEGER, d INTEGER, first INTEGER, last INTEGER, PRIMARY KEY(app, slot, remote, port, host, tool)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS stops(minute INTEGER, app TEXT, remote TEXT, host TEXT, n INTEGER, freed INTEGER, PRIMARY KEY(minute, app, remote, host)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS tools(app TEXT, tool TEXT, path TEXT, remote TEXT, first INTEGER, last INTEGER, PRIMARY KEY(app, path, remote)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS incoming(app TEXT, ip TEXT, host TEXT, port INTEGER, n INTEGER, first INTEGER, last INTEGER, PRIMARY KEY(app, ip)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS programs(path TEXT PRIMARY KEY, url TEXT, blocked INTEGER, first INTEGER, last INTEGER);
CREATE TABLE IF NOT EXISTS phone_net(device TEXT, bundle TEXT, domain TEXT, hits INTEGER, first INTEGER, last INTEGER);
CREATE TABLE IF NOT EXISTS phone_use(device TEXT, bundle TEXT, category TEXT, n INTEGER, last INTEGER);
CREATE TABLE IF NOT EXISTS phone_flow(device TEXT, day INTEGER, app TEXT, remote TEXT, host TEXT, o INTEGER, i INTEGER, first INTEGER, last INTEGER, PRIMARY KEY(device, day, app, remote)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS phone_dns(device TEXT, day INTEGER, host TEXT, n INTEGER, first INTEGER, last INTEGER, PRIMARY KEY(device, day, host)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS day_totals(at INTEGER PRIMARY KEY, o INTEGER, i INTEGER, apps INTEGER);
CREATE INDEX IF NOT EXISTS flow_app ON flows(app, minute);
CREATE TABLE IF NOT EXISTS reads(path TEXT, owner TEXT, kind TEXT, n INTEGER, first INTEGER, last INTEGER, PRIMARY KEY(path, owner, kind)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS agent_files(path TEXT PRIMARY KEY, node INTEGER, at INTEGER);
CREATE TABLE IF NOT EXISTS agent_sessions(id TEXT PRIMARY KEY, title TEXT DEFAULT '', named INTEGER DEFAULT 0, folder TEXT, first REAL, last REAL);
CREATE TABLE IF NOT EXISTS agent_steps(id TEXT PRIMARY KEY, session TEXT, kind TEXT, start REAL, end REAL, ok INTEGER, file TEXT, at INTEGER, n INTEGER, what TEXT, sub INTEGER);
CREATE INDEX IF NOT EXISTS agent_step_time ON agent_steps(start);
CREATE INDEX IF NOT EXISTS agent_step_session ON agent_steps(session, start);
CREATE TABLE IF NOT EXISTS agent_net(session TEXT, step TEXT, tool TEXT, remote TEXT, host TEXT, first INTEGER, last INTEGER, o INTEGER, i INTEGER, how TEXT, PRIMARY KEY(session, step, tool, remote, host)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS agent_flags(session TEXT, kind TEXT, what TEXT, step TEXT, line INTEGER, first REAL, last REAL, n INTEGER, file TEXT, at INTEGER, size INTEGER, PRIMARY KEY(session, kind, what));
CREATE TABLE IF NOT EXISTS agent_finds(finding INTEGER PRIMARY KEY, session TEXT, step TEXT, how TEXT);
CREATE TABLE IF NOT EXISTS chains(leaf TEXT, via TEXT, first INTEGER, last INTEGER, PRIMARY KEY(leaf, via)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS marks(app TEXT, remote TEXT, host TEXT, list TEXT, last INTEGER, PRIMARY KEY(app, remote, host)) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS host_name ON hosts(host);
CREATE TABLE IF NOT EXISTS beats(path TEXT, host TEXT, ts INTEGER, PRIMARY KEY(path, host, ts)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS explained(k TEXT PRIMARY KEY, text TEXT, ts INTEGER);
CREATE TABLE IF NOT EXISTS meta(k TEXT PRIMARY KEY, v TEXT);
"""


KEEP = 3      # daily copies


def damaged(x):
    """Really broken, not just busy, full or locked."""
    return isinstance(x, sqlite3.DatabaseError) and any(w in str(x) for w in ("malformed", "not a database", "damaged"))


def sound(db):
    if db.execute("PRAGMA quick_check(1)").fetchone()[0] != "ok": raise sqlite3.DatabaseError("damaged")


class Store:
    def __init__(self, path=None):
        path = path or os.path.join(DATA, "macwatch.db"); self.path, self.mended, self.lock = path, None, threading.RLock(); self.side, self.side_lock = None, threading.Lock()
        try: self.open(path)
        except sqlite3.DatabaseError as x:
            if path == ":memory:" or not damaged(x): raise
            self.mended = self.mend(path); self.open(path)

    def mend(self, path):
        """Puts the damaged file aside and goes on with the newest good copy, or empty. The day of that copy, or ''."""
        try: self.db.close()
        except (AttributeError, sqlite3.Error): pass
        aside = os.path.join(os.path.dirname(path), "damaged"); os.makedirs(aside, mode=0o700, exist_ok=True)
        for end in ("", "-wal", "-shm"):
            to = os.path.join(aside, os.path.basename(path) + end)
            if os.path.exists(to): os.remove(to)      # only the last damaged one is kept
            if os.path.exists(path + end): os.replace(path + end, to)
        for c in sorted(self.copies(), reverse=True):
            try:
                db = sqlite3.connect(c); sound(db); db.close(); shutil.copyfile(c, path); os.chmod(path, 0o600); return c[-13:-3]
            except (sqlite3.Error, OSError): continue
        return ""

    def copies(self): return glob.glob(os.path.join(os.path.dirname(self.path), "copies", "macwatch-????-??-??.db"))

    def copy(self, now=None):
        """One copy a day, the last three are kept. A damaged database never replaces a good copy."""
        if self.path == ":memory:": return
        folder = os.path.join(os.path.dirname(self.path), "copies"); to = os.path.join(folder, time.strftime("macwatch-%Y-%m-%d.db", time.localtime(now or time.time()))); part = to + ".part"
        if os.path.exists(to): return
        os.makedirs(folder, mode=0o700, exist_ok=True)
        with self.lock:
            sound(self.db)
            if os.path.exists(part): os.remove(part)
            os.close(os.open(part, os.O_CREAT | os.O_RDWR, 0o600)); db = sqlite3.connect(part)
            try: self.db.backup(db); db.execute("PRAGMA journal_mode=DELETE")
            finally: db.close()
        os.replace(part, to)
        for x in glob.glob(os.path.join(folder, "*.part*")): os.remove(x)
        for old in sorted(self.copies())[:-KEEP]: os.remove(old)

    def open(self, path):
        if path != ":memory:":
            os.makedirs(os.path.dirname(path), exist_ok=True)
            os.chmod(os.path.dirname(path), 0o700)      # this is a browsing history: owner only
            os.close(os.open(path, os.O_CREAT | os.O_RDWR, 0o600)); os.chmod(path, 0o600)
        self.db = sqlite3.connect(path, check_same_thread=False, isolation_level=None)
        self.db.row_factory = sqlite3.Row; sound(self.db)
        self.db.execute("PRAGMA journal_mode=WAL"); self.db.execute("PRAGMA synchronous=NORMAL")
        self.db.executescript(SCHEMA)
        self.db.execute("PRAGMA secure_delete=ON")          # blanks what is deleted in this file. The daily copies and an SSD may keep it a little longer
        have = [r[1] for r in self.db.execute("PRAGMA table_info(findings)")]
        for name, kind in (("notified", "INTEGER DEFAULT 0"), ("told", "INTEGER DEFAULT 0"), ("detail", "TEXT DEFAULT ''")):
            if name not in have: self.db.execute(f"ALTER TABLE findings ADD COLUMN {name} {kind}")
        # A malware mark used to sit on the address, and so on every app that used it. Now it belongs to one app and one site.
        self.db.execute("INSERT OR IGNORE INTO marks SELECT f.app, f.remote, '', r.bad, f.last FROM findings f JOIN remotes r USING(remote) WHERE f.kind='malware' AND r.bad IS NOT NULL")
        self.db.execute("UPDATE remotes SET bad=NULL WHERE bad IS NOT NULL")
        # Blocks used to sit on the address, which many sites can share. Once: older ones get the newest name of their address.
        if not self.db.execute("SELECT 1 FROM meta WHERE k='stops'").fetchone():
            self.db.execute("""INSERT OR IGNORE INTO stops SELECT f.minute, f.app, f.remote, COALESCE((SELECT host FROM hosts h WHERE h.app=f.app AND h.remote=f.remote ORDER BY last DESC LIMIT 1), ''), SUM(f.denied), NULL
                FROM flows f WHERE f.denied>0 GROUP BY f.minute, f.app, f.remote"""); self.db.execute("INSERT INTO meta VALUES('stops','1')")
        # The same for amounts: older ones get the newest site and program of their address.
        if not self.db.execute("SELECT 1 FROM meta WHERE k='parts'").fetchone():
            self.db.execute("""INSERT OR IGNORE INTO parts SELECT app, minute/900*900, remote, port, COALESCE((SELECT host FROM hosts h WHERE h.app=f.app AND h.remote=f.remote ORDER BY last DESC LIMIT 1), ''),
                COALESCE((SELECT tool FROM tools t WHERE t.app=f.app AND t.remote=f.remote ORDER BY last DESC LIMIT 1), ''), SUM(bout), SUM(bin), SUM(denied), MIN(minute), MAX(minute) FROM flows f GROUP BY 1, 2, 3, 4"""); self.db.execute("INSERT INTO meta VALUES('parts','1')")

    def q(self, sql, *a):
        with self.lock:
            return [dict(r) for r in self.db.execute(sql, a).fetchall()]

    def slow(self, sql, *a):
        """For long looks back. Its own connection, so recording never waits for it."""
        if self.path == ":memory:": return self.q(sql, *a)
        with self.side_lock:
            if self.side is None: self.side = sqlite3.connect(self.path, check_same_thread=False, isolation_level=None); self.side.row_factory = sqlite3.Row; self.side.execute("PRAGMA query_only=ON")
            return [dict(r) for r in self.side.execute(sql, a).fetchall()]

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
        for table, col in (("flows", "minute"), ("stops", "minute"), ("parts", "last"), ("phone_flow", "last"), ("events", "ts"), ("uses", "start"), ("hosts", "last"), ("tools", "last"), ("incoming", "last"), ("programs", "last"),
                           ("findings", "last"), ("marks", "last"), ("explained", "ts"), ("phone_net", "last"), ("phone_dns", "last"), ("reads", "last"), ("chains", "last"), ("phone_use", "last")): self.x(f"DELETE FROM {table} WHERE {col}<?", cut)
        self.x("DELETE FROM beats WHERE ts<?", now - 3 * 86400); self.x("DELETE FROM day_totals WHERE at<?", cut)
        if now - (self.get("pruned") or 0) < 86400: return
        # An address or a company goes when nothing that is left refers to it.
        self.x("DELETE FROM remotes WHERE remote NOT IN (SELECT remote FROM flows UNION SELECT remote FROM findings UNION SELECT remote FROM hosts UNION SELECT remote FROM phone_flow)")
        self.x("""DELETE FROM seen WHERE first<? AND NOT EXISTS (SELECT 1 FROM flows f JOIN remotes r USING(remote) WHERE f.app=seen.app AND (seen.kind='company' AND r.org=seen.value OR seen.kind='country' AND r.cc=seen.value))""", cut)
        self.set("aways", [w for w in self.get("aways") or [] if w[1] > cut]); self.set("away", None)
        self.set("pruned", now)
