"""What an AI coding agent did on this Mac that deserves a look. The rules are in flags.py; ordinary work is never listed.
Claude Code writes a record of every session anyway, so nothing is installed into it and nothing is changed there. Kept here is when a command ran
and where in the record it stands, to link alerts and connections to it. Its words stay in Claude's own file and are read when you open the page.
Nothing found in a record is ever run or followed. It is text to show, and an agent could have changed it. What this Mac saw it cannot change."""
import collections, ctypes, glob, hashlib, json, os, re, stat, struct, threading, time
from datetime import datetime
from .apps import app_name, real_path
from . import flags
from .flags import MAYBE_RAW, command, connector, edit, hide, leaks, lines, part, which
from .lookups import group
from .sources import missed, when

HOME = os.path.expanduser("~/.claude")
APPS = {"claude", "Claude"}
OWN = {"anthropic.com", "claude.ai", "claude.com", "claudeusercontent.com"}      # the agent talking to its maker, which it always does
KINDS = {"Bash": "run", "Edit": "change", "Write": "change", "NotebookEdit": "change", "MultiEdit": "change", "Read": "read", "Grep": "read", "Glob": "read", "WebFetch": "web", "WebSearch": "web", "Agent": "agent", "Task": "agent"}
BUSY = ("run", "web", "connector")            # steps that can reach the internet
SETTLE, HUGE, KEEP = 9, 2_000_000, 90 * 86400
SID = re.compile(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}")
LIB = ctypes.CDLL(None)


# ---- processes ----
def born(pid):
    """(parent, start time) of a process, or None."""
    b = ctypes.create_string_buffer(136)
    try: n = LIB.proc_pidinfo(pid, 3, ctypes.c_uint64(0), b, 136)
    except AttributeError: return None
    return (struct.unpack_from("I", b, 16)[0], struct.unpack_from("Q", b, 120)[0]) if n == 136 else None


def carried(pid):
    """The session number a program inherited from its agent, even after its parent is gone. Only that number is looked for; the rest is dropped at once."""
    b = ctypes.create_string_buffer(1 << 20); n = ctypes.c_size_t(1 << 20)
    try:
        if LIB.sysctl((ctypes.c_int * 3)(1, 49, pid), 3, b, ctypes.byref(n), None, ctypes.c_size_t(0)): return ""
    except AttributeError: return ""
    m = re.search(rb"\0CLAUDE_CODE_SESSION_ID=([0-9a-f-]{36})\0", b.raw[:n.value]); return m[1].decode() if m else ""


# ---- text ----
SECRET = [(re.compile(r"\b(sk-|ghp_|gho_|github_pat_|xox[a-z]-|glpat-|AKIA|AIza|eyJ)[\w.-]{8,}"), r"\1hidden"), (re.compile(r"(?i)(//[^/\s:@]+:)[^@\s/]+@"), r"\1hidden@"),
          (re.compile(r"(?i)((?:pass(?:word|wd)?|secret|token|api[_-]?key|access[_-]?key|authorization|cookie)[\"']?\s*[=:]\s*)(?:(?:bearer|basic)\s+)?(?:\"[^\"]*\"|'[^']*'|[^\s\"'&;|]+)"), r"\1hidden"), (re.compile(r"(?i)\b(bearer\s+)[\w.~+/=-]{8,}"), r"\1hidden"),
          (re.compile(r"\b(?=[\w-]*\d)(?=[\w-]*[a-z])(?=[\w-]*[A-Z])[\w-]{36,}\b"), "hidden")]


def safe(text, most=400):
    """Hides what looks like a password or key. It cannot know every kind, so the page says so."""
    text = hide(re.sub(r"[\x00-\x08\x0b-\x1f\x7f]", " ", str(text or ""))[:most * 4])
    for r, to in SECRET: text = r.sub(to, text)
    text = text.strip(); return text if len(text) <= most else text[:most].rstrip() + "..."


def tool_name(path): return "Python" if "/Python.app/" in (path or "") else app_name(path)
def home(path): return re.sub(r"^" + re.escape(os.path.expanduser("~")) + r"(?=/|$)", "~", str(path or ""))
def stamp(text): return datetime.fromisoformat(text.replace("Z", "+00:00")).timestamp()


def asked(d):
    """The words of a request that you typed, or ''. Notes the app itself puts into the record do not count."""
    c, who = (d.get("message") or {}).get("content"), d.get("origin")
    if d.get("isMeta") or d.get("isSidechain") or d.get("isCompactSummary") or "toolUseResult" in d or isinstance(who, dict) and who.get("kind") != "human": return ""
    if isinstance(c, list):
        if any(isinstance(x, dict) and x.get("type") == "tool_result" for x in c): return ""
        t = "\n".join(x.get("text", "") for x in c if isinstance(x, dict) and x.get("type") == "text"); t = t or ("A picture" if any(isinstance(x, dict) and x.get("type") == "image" for x in c) else "")
    else: t = c if isinstance(c, str) else ""
    t = re.sub(r"<system-reminder\b.*?(</system-reminder[^>]*>|$)", " ", t, flags=re.S); t = re.sub(r"<pasted_content\b.*?(</pasted_content[^>]*>|$)", "(with pasted text)", t, flags=re.S).strip(); return "" if t.startswith(("<", "This session is being continued", "[Request interrupted")) else t


def words(name, i):
    """One step in plain words: (what it was for, the exact command or place)."""
    get = lambda *k: next((str(i[x]) for x in k if i.get(x)), "")
    if name == "Bash" or name.startswith("mcp__") and isinstance(i.get("command"), str): return safe(get("description"), 160), safe(get("command"))
    if name in ("Edit", "Write", "NotebookEdit", "MultiEdit"): return ("Wrote " if name == "Write" else "Changed ") + safe(os.path.basename(get("file_path", "notebook_path")), 120), safe(home(get("file_path", "notebook_path")), 200)
    if name == "WebFetch": return "Opened a page", safe(get("url"), 300)
    if name == "WebSearch": return "Searched the web", safe(get("query"), 200)
    if name in ("Agent", "Task"): return "Started a helper: " + safe(get("description"), 120), ""
    if name.startswith("mcp__"): p = name.split("__"); return "Used " + safe(p[-1].replace("_", " "), 80), safe(p[1].replace("_", " ") if not SID.match(p[1]) else "a connector of your account", 80)
    return "Read " + safe(os.path.basename(get("file_path", "path", "pattern")), 120), safe(home(get("file_path", "path")), 200)


class Agents:
    def __init__(self, engine, folder=HOME, look=born, env=carried, path=real_path):
        self.e, self.s, self.folder, self.look, self.env, self.path = engine, engine.s, os.path.realpath(folder), look, env, path
        self.live, self.owners, self.saw, self.wait, self.blames, self.lock, self.globbed, self.pruned, self.ready, self.began = {}, {}, {}, [], [], threading.Lock(), 0, 0, False, int(engine.now()); self.made, self.latest = collections.defaultdict(set), {}

    def renew(self):
        """After a change of the rules every record is read again, so that old sessions follow the new ones. What you marked as fine stays."""
        with open(flags.__file__, "rb") as f: now = hashlib.sha256(f.read()).hexdigest()[:16]
        if self.s.get("agent_rules") != now: self.s.x("DELETE FROM agent_flags"); self.s.x("DELETE FROM agent_files"); self.s.set("agent_rules", now); self.ready = False

    def deaf(self):
        """Claude is working, yet nothing was read for four days: its record may have moved or changed its form."""
        now = self.e.now(); last = self.s.q("SELECT MAX(start) t FROM agent_steps")[0]["t"]
        return bool(last) and now - last > 4 * 86400 and (self.s.q("SELECT SUM(bout) o FROM flows WHERE app='claude' AND minute>?", int(now) - 3 * 86400)[0]["o"] or 0) > 1_000_000

    # ---- its own record ----
    def registry(self):
        """{process: session} of the agents that run now. The key files next to them are never opened."""
        out = {}
        for p in glob.glob(os.path.join(self.folder, "sessions", "*.json")):
            if not re.fullmatch(r"\d+\.json", os.path.basename(p)): continue
            try:
                with open(p, encoding="utf-8") as f: d = json.load(f)
                pid, sid, b = int(d["pid"]), str(d["sessionId"]), self.look(int(d["pid"]))
                if b and SID.fullmatch(sid) and b[1] <= d.get("startedAt", 0) / 1000 + 5: out[pid] = dict(id=sid, busy=d.get("status") == "busy", name=str(d.get("name") or "")[:120])
            except (OSError, ValueError, KeyError, TypeError): continue
        if out != self.live: self.live = out
        return out

    def files(self):
        p = os.path.join(self.folder, "projects", "*"); return [f for f in glob.glob(os.path.join(p, "*.jsonl")) + glob.glob(os.path.join(p, "*", "subagents", "*.jsonl")) if os.path.realpath(f).startswith(self.folder + os.sep)]

    def read(self, path):
        """The lines added since last time. A line that is still being written waits."""
        st = os.stat(path)
        if not stat.S_ISREG(st.st_mode) or self.e.now() - st.st_mtime > KEEP: return 0
        had = (self.s.q("SELECT node, at FROM agent_files WHERE path=?", path) or [dict(node=0, at=0)])[0]; at = had["at"] if had["node"] == st.st_ino and st.st_size >= had["at"] else 0
        if at == st.st_size and had["node"]: return 0
        got, start = [], at
        with open(path, "rb") as f:
            f.seek(at)
            for line in f:
                if not line.endswith(b"\n"): break
                try: got += self.line(line, path, at)
                except (ValueError, KeyError, TypeError, AttributeError, RecursionError): pass      # one odd line must not hide the rest
                at += len(line)
                if at - start > 60_000_000: break      # the first look at a long history takes several turns
        def work():
            for sql, *a in got: self.s.x(sql, *a)
            self.s.x("INSERT OR REPLACE INTO agent_files VALUES(?,?,?)", path, st.st_ino, at)
        self.s.tx(work); return at - start

    def line(self, raw, path, at):
        """[statement] for one line of the record. Only the few kinds that matter are taken apart."""
        head = raw[:400]
        if b'"tool_result"' in raw and len(raw) > HUGE:      # a very large answer: only its number and time are needed
            i, t = re.search(rb'"tool_use_id":\s*"([\w-]+)"', raw), re.findall(rb'"timestamp":\s*"([\dT:.Z+-]+)"', raw[:3000] + raw[-60000:])
            return [("UPDATE agent_steps SET end=? WHERE id=?", stamp(t[-1].decode()), i[1].decode())] if i and t else []
        if len(raw) > HUGE or not (b'"tool_use"' in raw or b'"tool_result"' in raw or b'"user"' in head or b'"user"' in raw and b'"origin"' in raw or b'itle"' in head): return []
        d = json.loads(raw); sid = str(d.get("sessionId") or "")
        if not SID.fullmatch(sid): return []
        if d.get("type") in ("custom-title", "ai-title"):
            own = d["type"] == "custom-title"; t = safe(d.get("customTitle") if own else d.get("aiTitle"), 120)
            return [("INSERT INTO agent_sessions(id,title,named) VALUES(?,?,?) ON CONFLICT(id) DO UPDATE SET title=excluded.title, named=excluded.named WHERE excluded.named>=named", sid, t, int(own))] if t else []
        if d.get("type") not in ("user", "assistant") or not d.get("timestamp"): return []
        ts, sub = stamp(d["timestamp"]), int(bool(d.get("isSidechain")))
        if self.e.was_off(ts): return []
        risky = MAYBE_RAW.search(raw)
        def flag(kind, what, step="", line=0): out.append(("INSERT INTO agent_flags VALUES(?,?,?,?,?,?,?,1,?,?,?) ON CONFLICT DO UPDATE SET n=n+1, last=MAX(last,excluded.last), step=excluded.step, line=excluded.line, file=excluded.file, at=excluded.at, size=excluded.size", sid, kind, safe(what, 240), step, line, ts, ts, path, at, len(raw)))
        def scan(text, step="", typed=False, rows=()):
            for n, end in leaks(text, typed) if risky else (): flag("leak", f"{n}{' ending in ' + end if end else ''} is in the chat", step, next((k for k, l in enumerate(rows) if (n, end) in leaks(l, typed)), 0))
        out = [("INSERT INTO agent_sessions(id,folder,first,last) VALUES(?,?,?,?) ON CONFLICT(id) DO UPDATE SET first=MIN(COALESCE(first,excluded.first),excluded.first), last=MAX(COALESCE(last,0),excluded.last), folder=COALESCE(folder,excluded.folder)", sid, home(d.get("cwd"))[:300], ts, ts)]
        step = lambda i, kind, what="": out.append(("INSERT OR IGNORE INTO agent_steps VALUES(?,?,?,?,?,1,?,?,?,?,?)", i, sid, kind, ts, ts if kind == "ask" else None, path, at, len(raw), what, sub))
        own = asked(d) if d["type"] == "user" else ""
        if own and d.get("uuid"): step(str(d["uuid"]), "ask"); scan(own, str(d["uuid"]), True, own.split("\n"))
        c = (d.get("message") or {}).get("content")
        for x in c if isinstance(c, list) else ():
            if not isinstance(x, dict): continue
            if x.get("type") == "tool_use":
                n, i = str(x.get("name")), x.get("input") if isinstance(x.get("input"), dict) else {}; kind = KINDS.get(n) or ("connector" if n.startswith("mcp__") and not n.startswith(("mcp__ccd_", "mcp__visualize__")) else "")      # the app's own helpers are not news
                if n == "Bash" or n.startswith("mcp__") and isinstance(i.get("command"), str):      # also what it types into the app's terminal
                    kind = "run"
                    cmd = str(i.get("command") or "")
                    for k, w in command(cmd, str(d.get("cwd") or ""), self.made[sid]): flag(k, w, str(x["id"]), which(cmd, w))
                elif kind in ("change", "read") and i.get("file_path"):
                    if kind == "change": self.made[sid].add(str(i["file_path"]))
                    for k, w in edit(i["file_path"], kind == "change"): flag(k, w, str(x["id"]))
                elif kind == "connector":
                    for k, w in connector(n): flag(k, w, str(x["id"]))
                scan(json.dumps(i, ensure_ascii=False), str(x["id"]), rows=lines(str(i.get("command") or ""))); self.latest[str(x["id"])] = words(n, i) if kind or n else ("", "")
                if len(self.latest) > 400: self.latest.pop(next(iter(self.latest)))
                if kind: step(str(x["id"]), kind, home(i.get("file_path") or i.get("notebook_path"))[:400] if kind == "change" else "")
            elif x.get("type") == "tool_result":
                a, b = self.latest.pop(str(x.get("tool_use_id")), ("", "")); no = {"automode-blocked": "Auto mode stopped this", "permission-rule": "One of your rules stopped this", "user-rejected": "You said no to this"}.get(d.get("toolDenialKind"))
                if no: flag("stopped", f"{no}: {a or b.split(chr(10))[0] or 'a step'}", str(x.get("tool_use_id")))
                scan(json.dumps(x.get("content"), ensure_ascii=False), str(x.get("tool_use_id")))
                out.append(("UPDATE agent_steps SET end=?, ok=? WHERE id=?", ts, int(not x.get("is_error")), str(x.get("tool_use_id"))))
        return out

    def text(self, r):
        """Reads one step back from Claude's own file: (words, exact text). Empty when the record is gone."""
        try:
            if not os.path.realpath(r["file"]).startswith(self.folder + os.sep): return "", ""
            with open(r["file"], "rb") as f: f.seek(r["at"]); d = json.loads(f.read(r["n"]))
            if r["kind"] == "ask": return safe(asked(d), 600), ""
            most = r.get("most", 400)
            x = next(x for x in d["message"]["content"] if isinstance(x, dict) and x.get("id") == r["id"]); a, b = words(x["name"], x["input"]); return a, safe(x["input"].get("command"), most) if isinstance(x["input"].get("command"), str) else b
        except (OSError, ValueError, KeyError, TypeError, AttributeError, StopIteration): return "", ""

    # ---- what this Mac saw ----
    def owner(self, pid):
        """(session, start of the command it belongs to) for a process, or None."""
        chain, p = [], pid
        for _ in range(40):
            if p in self.live: return self.live[p]["id"], chain[-1][1] if chain else 0
            b = self.look(p) if p > 1 else None
            if not b: break
            if (p, b[1]) in self.owners: return self.owners[(p, b[1])]
            chain.append((p, b[1])); p = b[0]
        got = next(((sid, b) for q, b in reversed(chain) for sid in [self.env(q)] if sid), None)
        if len(self.owners) > 5000: self.owners.clear()
        if chain: self.owners[chain[0]] = got
        return got

    def remember(self, pid):
        """Notes the owner while the parents still run. Later only the program itself may be left."""
        got, b = self.owner(pid), self.look(pid)
        if got and b: self.owners[(pid, b[1])] = got
        return got

    def witness(self, rows):
        """From nettop, which knows the exact process: this session's program holds this connection."""
        now = self.e.now()
        for r in rows:
            got = self.remember(r["pid"])
            if not got: continue
            with self.lock:
                self.saw.setdefault((r["ip"], tool_name(self.path(r["pid"]) or r["short"])), {})[got[0]] = (got[1], now)
                if len(self.saw) > 4000: self.saw = {k: v for k, v in self.saw.items() if now - max(t for _, t in v.values()) < 600}

    def net(self, rows, ts):
        """Every connection passes here. Those of an agent, or of a program seen under one, wait a few seconds for its record to catch up."""
        for r in rows:
            name = tool_name(r["tool"]) if r.get("tool") else app_name(r["path"]) if r["app"] in APPS else r["app"]
            if r["app"] not in APPS and (r["ip"], name) not in self.saw or r.get("incoming"): continue
            try: at = when(r["ts"]) if r.get("ts") else ts
            except (ValueError, TypeError): at = ts
            with self.lock:
                if len(self.wait) < 20000: self.wait.append((self.e.now(), at, name, r["app"], r["ip"], (r.get("host") or "").lower(), r["bout"], r["bin"]))

    def running(self, at, kinds=BUSY, sid=None):
        """The steps that were going on at a moment. One without an end counts for an hour."""
        return self.s.q(f"SELECT * FROM agent_steps WHERE kind IN ({','.join('?' * len(kinds))}) AND start<=? AND start>? AND COALESCE(end, start+3600)>=?" + (" AND session=?" if sid else "") + " ORDER BY start", *kinds, at + 2, at - 43200, at - 2, *([sid] if sid else []))

    def match(self, at, name, ip="", host="", who=None):
        """(session, step, how). seen: the process itself led to the session. probably: only one session was busy at that moment. Else nothing is claimed."""
        with self.lock: seen = {k: v for k, v in self.saw.get((ip, name), {}).items() if abs(at - v[1]) < 180} if ip else {}
        if who: seen = {who[0]: (who[1], at)}
        if len(seen) == 1:
            sid, (b, _) = next(iter(seen.items())); how = "seen"; steps = self.running(b or at, ("run",), sid) if name not in APPS else self.running(at, ("web",), sid)
        elif seen: return None
        else:
            steps = [r for r in self.running(at) if r["kind"] == ("web" if name in APPS else "run")]; how = "probably"
            if len({r["session"] for r in steps}) != 1: return None
            sid = steps[0]["session"]
        if len(steps) > 1:            # several at once: the one that names the site or the program
            t = {r["id"]: " ".join(self.text(r)).lower() for r in steps[-12:]}; steps = next((x for x in ([r for r in steps if host and host in t.get(r["id"], "")], [r for r in steps if name.lower() in t.get(r["id"], "")]) if len(x) == 1), [])
        return sid, steps[0]["id"] if steps else "", how

    def blame(self, kind, ts, ppid):
        """A finding about a program that opened something: was it an agent's? Asked at once, while its parents may still run."""
        self.blames.append((self.e.now(), kind, ts, self.remember(ppid) if ppid > 1 else None))

    def save(self, rows):
        """Links finished connections to a session and a step, and to a finding about the same connection."""
        done = {}
        for at, name, app, ip, host, o, i in rows:
            if not (ip or host) or name in APPS and (not host or group(host) in OWN): continue
            k = (int(at), name, ip, host)
            if k not in done: done[k] = self.match(at, name, ip, host)
            if not done[k]: continue
            sid, step, how = done[k]; rem = ip or host
            self.s.x("""INSERT INTO agent_net VALUES(?,?,?,?,?,?,?,?,?,?) ON CONFLICT DO UPDATE SET first=MIN(first,excluded.first), last=MAX(last,excluded.last), o=o+excluded.o, i=i+excluded.i, how=CASE WHEN excluded.how='seen' THEN 'seen' ELSE how END""", sid, step, name, rem, host, int(at), int(at), o, i, how)
            for f in self.s.q("SELECT id FROM findings WHERE remote=? AND ts BETWEEN ? AND ? AND app IN (?,?)", rem, int(at) - 90, int(at) + 90, app, name): self.s.x("INSERT INTO agent_finds VALUES(?,?,?,?) ON CONFLICT DO UPDATE SET session=excluded.session, step=excluded.step, how=excluded.how WHERE excluded.how='seen' OR how<>'seen'", f["id"], sid, step, how)

    def look_back(self, until, read=missed):
        """Once: sessions from before the recorder get what is still known, matched by time. Little Snitch's files hold the last hours,
        and for older ones there is the first and last contact of each program with each address, without amounts."""
        rows = collections.Counter(), collections.Counter()
        for ts, l in read(int(self.e.now() - KEEP), until):
            for r in l:
                if r.get("incoming") or app_name(r["path"]) not in APPS: continue
                k = (ts, tool_name(r["tool"] or r["path"]), app_name(r["path"]), r["ip"], r["host"].lower()); rows[0][k] += r["bout"]; rows[1][k] += r["bin"]
        for r in self.s.q(f"SELECT t.app, t.path, t.remote, t.first, t.last, (SELECT host FROM hosts h WHERE h.app=t.app AND h.remote=t.remote ORDER BY last DESC LIMIT 1) host FROM tools t WHERE t.app IN ({','.join('?' * len(APPS))})", *APPS):
            for at in {r["first"], r["last"]}: k = (at, tool_name(r["path"]), r["app"], r["remote"] if ":" in r["remote"] or r["remote"][-1:].isdigit() else "", (r["host"] or "").lower()); rows[0][k] += 0; rows[1][k] += 0
        self.save([(*k, rows[0][k], rows[1][k]) for k in sorted(rows[0])]); return len(rows[0])

    def settle(self):
        now = self.e.now()
        with self.lock: due = [w for w in self.wait if now - w[0] >= SETTLE]; self.wait = [w for w in self.wait if now - w[0] < SETTLE]
        self.save([w[1:] for w in due])
        for b in [b for b in self.blames if now - b[0] >= SETTLE]:
            self.blames.remove(b); got = self.match(b[2], "", who=b[3])
            for f in self.s.q("SELECT id FROM findings WHERE kind=? AND (ts=? OR last=?)", b[1], b[2], b[2]) if got else (): self.s.x("INSERT OR REPLACE INTO agent_finds VALUES(?,?,?,?)", f["id"], *got)

    # ---- always on ----
    def tick(self):
        now = self.e.now(); live = self.registry(); n = 0
        if live or now - self.globbed > 60 or not self.ready:
            self.globbed = now; more = False
            for f in sorted(self.files(), key=lambda f: -os.path.getmtime(f) if os.path.exists(f) else 0):
                try: n = self.read(f)
                except OSError: continue
                if n > 5_000_000: more = True; time.sleep(.2)      # the page stays quick during the first look
            self.ready = not more
            if self.ready and self.s.get("agents_back") is None: self.s.set("agents_from", self.began); self.s.set("agents_back", self.look_back(self.began))
        self.settle()
        if now - self.pruned > 86400: self.pruned = now; self.prune(int(now - KEEP))

    def prune(self, cut):
        for r in self.s.q("SELECT id FROM agent_sessions WHERE COALESCE(last,0)<? AND last IS NOT NULL", cut):
            for t in ("agent_steps", "agent_net", "agent_finds", "agent_flags"): self.s.x(f"DELETE FROM {t} WHERE session=?", r["id"])
            self.s.x("DELETE FROM agent_sessions WHERE id=?", r["id"])
        for r in self.s.q("SELECT path FROM agent_files"):
            if not os.path.exists(r["path"]): self.s.x("DELETE FROM agent_files WHERE path=?", r["path"])

    def run(self, stop):
        if not os.path.isdir(os.path.join(self.folder, "projects")):
            stop.wait(3600); return
        self.renew()
        while True:
            self.tick()
            if stop.wait(3): return

    # ---- for the page ----
    def title(self, r): return r["title"] or next((v["name"] for v in self.live.values() if v["id"] == r["id"] and v["name"]), "") or "Session in " + (os.path.basename((r["folder"] or "").rstrip("/")).replace("~", "your home folder") or "an unknown folder")

    def spots(self, rows):
        """Connections with where they went, the largest first."""
        out = []
        for r in rows:
            g = (self.s.q("SELECT cc, city, org, near, ip FROM remotes WHERE remote=?", r["remote"]) or [dict(cc="", city="", org="", near=0, ip=r["remote"])])[0]
            out.append(dict(tool="" if r["tool"] in APPS else r["tool"], site=r["host"] or r["remote"], org=g["org"] or "", place="Near you" if g["near"] else (g["city"] or "").split(" (")[0], cc="" if g["near"] else g["cc"] or "", o=r["o"], i=r["i"], first=r["first"], how=r["how"], bad=bool((self.e.feeds.match(g["ip"] or "", r["host"]) or {}).get("sure"))))
        return sorted(out, key=lambda x: (-x["bad"], -(x["o"] + x["i"])))

    def fine(self): return {tuple(x) for x in self.s.get("agent_fine") or []}

    def answer(self, id=None, ok=True, seen=False):
        """Fine: this exact thing is not shown again, also when it happens again."""
        if seen: self.s.set("agent_seen", int(self.e.now())); return True
        if type(id) is not int or not 0 < id < 1 << 62: return False
        r = self.s.q("SELECT kind, what FROM agent_flags WHERE rowid=?", id)
        if not r: return False
        have = self.fine(); k = (r[0]["kind"], r[0]["what"]); (have.add if ok else have.discard)(k); self.s.set("agent_fine", sorted(have)[-2000:]); return True

    def fresh(self):
        """What was flagged since you last looked, for one line in Review."""
        ok = self.fine(); since = max(self.s.get("agent_seen") or 0, self.e.now() - 86400); return [r for r in self.s.q("SELECT kind, what, last, session, step FROM agent_flags WHERE last>? ORDER BY last DESC", since) if (r["kind"], r["what"]) not in ok]

    def short(self):
        """For the line in Review, which is always there: what is new, and how much was flagged this week."""
        ok = self.fine(); return dict(new=self.fresh(), week=sum((r["kind"], r["what"]) not in ok for r in self.s.q("SELECT kind, what FROM agent_flags WHERE last>?", self.e.now() - 7 * 86400)), here=bool(self.s.q("SELECT 1 FROM agent_sessions LIMIT 1")))

    def reached(self, rows):
        """The addresses that flagged steps contacted."""
        return [n for r in rows[:20] if r["step"] for n in self.s.q("SELECT remote, host FROM agent_net WHERE session=? AND step=? LIMIT 6", r["session"], r["step"])]

    def view(self, days=7):
        """Only what was flagged, by session, with the exact command."""
        since, ok, busy = self.e.now() - days * 86400, self.fine(), {v["id"]: v["busy"] for v in self.live.values()}; by, hidden = collections.OrderedDict(), []
        def exact(step, line, what):
            """(why, the one command, the whole one) of a step."""
            st = (self.s.q("SELECT * FROM agent_steps WHERE id=?", step) or [None])[0]; why, cmd = self.text(dict(st, most=6000)) if st else ("", "")
            if st and st["kind"] == "ask": return "Your own message", why, ""
            if line is None: line = which(cmd, what)
            l = lines(cmd); one = l[min(line, len(l) - 1)]; one = part(one, what) if st and st["kind"] == "run" else one.strip(); return why, one, cmd if cmd.strip() != one else ""
        for r in self.s.slow("SELECT f.rowid id, f.*, s.title, s.folder, s.last ended FROM agent_flags f JOIN agent_sessions s ON s.id=f.session WHERE f.last>=? ORDER BY s.last DESC, f.last DESC LIMIT 1500", since):
            if (r["kind"], r["what"]) in ok: hidden.append(dict(id=r["id"], kind=r["kind"], what=r["what"])); continue
            g = by.setdefault(r["session"], dict(id=r["session"], title=self.title(dict(r, id=r["session"])), folder=r["folder"], last=r["ended"], busy=busy.get(r["session"], False), flags=[]))
            why, one, whole = exact(r["step"], r["line"], r["what"]); net = self.spots(self.s.q("SELECT * FROM agent_net WHERE session=? AND step=?", r["session"], r["step"]))[:4] if r["step"] else []
            g["flags"].append(dict(id=r["id"], kind=r["kind"], what=r["what"], at=r["last"], first=r["first"], n=r["n"], why=why, line=one, whole=whole, net=net, gone=not one))
        for f in self.s.q("SELECT f.id, f.ts, f.why, a.session, a.step, a.how FROM agent_finds a JOIN findings f ON f.id=a.finding WHERE f.level='danger' AND f.ts>=? AND f.status IN ('open','done')", since):
            if f["session"] in by: why, one, whole = exact(f["step"], None, f["why"]); by[f["session"]]["flags"].insert(0, dict(id=0, kind="mac", what=f["why"], at=f["ts"], first=f["ts"], n=1, why=why, line=one, whole=whole, net=[], gone=False, sure=f["how"] == "seen"))
        n = self.s.q("SELECT COUNT(*) n, COUNT(DISTINCT session) s FROM agent_steps WHERE kind='run' AND start>=?", since)[0]
        return dict(days=days, commands=n["n"], ran=n["s"], sessions=list(by.values()), fine=hidden[:200], ready=self.ready)

    def blamed(self, ids):
        """{finding: which session and step caused it}, for the cards in Review."""
        out = {}
        for r in self.s.q(f"SELECT a.*, t.file, t.at, t.n, t.kind, t.start, s.title, s.folder FROM agent_finds a JOIN agent_sessions s ON s.id=a.session LEFT JOIN agent_steps t ON t.id=a.step WHERE a.finding IN ({','.join('?' * len(ids))})", *ids) if ids else ():
            a, b = self.text(dict(r, id=r["step"])) if r["file"] else ("", ""); out[r["finding"]] = dict(id=r["session"], title=self.title(dict(r, id=r["session"])), sure=r["how"] == "seen", at=r["start"], what=(lambda x: x if len(x) < 111 else x[:110].rstrip() + "...")((a or b).split("\n")[0]))
        return out
