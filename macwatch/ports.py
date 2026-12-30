"""Every open port of this Mac: which program holds it, who can reach it, what started it and who is connected at this moment.
Read fresh from macOS whenever somebody looks. Nothing is stored, so nothing here can go out of date."""
import ctypes, ipaddress, os, re, signal, struct, subprocess, time
from .access import DOORS, SEALED, runner
from .agents import LIB, born
from .apps import owner, real_path
from .geo import ROOT

# What usually listens there. Only said about programs of macOS, or as a hint for one of yours.
USUAL = {22: "Remote Login (SSH)", 53: "Name lookups", 80: "Web pages", 88: "Kerberos sign-in, part of macOS sharing", 443: "Web pages", 445: "File Sharing", 548: "File Sharing", 631: "Printing", 3031: "Remote Apple Events", 3283: "Remote Management", 3306: "MySQL database", 5000: "AirPlay Receiver", 5432: "PostgreSQL database",
         5900: "Screen Sharing", 6379: "Redis database", 7000: "AirPlay Receiver", 9050: "Tor", 11434: "Ollama", 27017: "MongoDB database"}
SHARING = {22, 445, 548, 3031, 3283, 5900}            # switched off in System Settings, not by ending a program
SERVERS = {"node", "deno", "bun", "python", "python3", "Python", "ruby", "php", "java", "go", "ngrok", "cloudflared", "vite", "esbuild", "next-server", "caddy", "http-server", "uvicorn", "gunicorn", "hugo", "wrangler", "workerd", "cargo", "air"}


def table(run=subprocess.run):
    """(open, connected) from macOS's own list, or an error when it could not be read: that must never look like "nothing open". open: [(host, port, process)], connected: [(local host, local port, far host, far port, process)]."""
    r = run(["/usr/sbin/netstat", "-anvW", "-p", "tcp"], capture_output=True, text=True, errors="replace", timeout=10); here, there = [], []
    for line in r.stdout.splitlines():
        p = line.split()
        if len(p) < 11 or not p[0].startswith("tcp"): continue
        host, _, port = p[3].rpartition("."); far, _, fport = p[4].rpartition("."); pid = p[10].rpartition(":")[2]
        if not port.isdigit() or not pid.isdigit(): continue
        if p[5] == "LISTEN": here.append((host.split("%")[0] or "*", int(port), int(pid)))
        elif p[5] == "ESTABLISHED" and fport.isdigit(): there.append((host.split("%")[0], int(port), far.split("%")[0], int(fport), int(pid)))
    if r.returncode or not here: raise subprocess.SubprocessError("no list of open ports")          # this page itself listens, so an empty list was not read either
    return here, there


def address(text):
    try: a = ipaddress.ip_address(text)
    except ValueError: return None
    return a.ipv4_mapped or a if a.version == 6 else a


def reach(hosts):
    """Who can get to a program that listens on these addresses: network, own (your devices through Tailscale) or mac."""
    kinds = set()
    for h in hosts:
        a = address(h)
        kinds.add("network" if a is None or a.is_unspecified else "mac" if a.is_loopback else "own" if a in ipaddress.ip_network("100.64.0.0/10" if a.version == 4 else "fd7a:115c:a1e0::/48") else "network")
    return "network" if "network" in kinds else "own" if "own" in kinds else "mac"


def folder(pid):
    """Where a program was started, which tells one 'node' from another. '' when macOS does not say."""
    b = ctypes.create_string_buffer(2352)
    try: n = LIB.proc_pidinfo(pid, 9, ctypes.c_uint64(0), b, 2352)
    except AttributeError: return ""
    return b.raw[152:1176].split(b"\0")[0].decode("utf-8", "replace") if n > 1176 else ""


class Ports:
    def __init__(self, engine, look=table, path=real_path, where=folder, info=born, user=owner):
        self.e, self.look, self.path, self.where, self.info, self.user = engine, look, path, where, info, user

    def who(self, pid):
        p = self.path(pid) or ("/sbin/launchd" if pid == 1 else ""); return p, self.e.known.name(p) if p else "A program of another account"

    def visitor(self, host, port, at, seen):
        """Who is at the other end: a program on this Mac, one of your devices, or an address."""
        a = address(host)
        if a is not None and a.is_loopback or host in seen:
            pid = at.get((host, port)); return self.who(pid)[1] if pid else "This Mac"
        return host

    def view(self, stop=False):
        here, there = self.look(); own = os.getpid(); at = {(h, p): pid for h, p, _, _, pid in there}; mine = {h for h, *_ in there}; rows = {}
        for h, p, pid in here:
            r = rows.setdefault((pid, p), dict(pid=pid, port=p, hosts=set())); r["hosts"].add(h)
        out = []
        for (pid, port), r in rows.items():
            path, app = self.who(pid); system = path.startswith(SEALED) or path == "/sbin/launchd"; b = self.info(pid); how = reach(r["hosts"]); project = self.where(pid) if not system else ""
            if path == "/sbin/launchd": app = DOORS.get(port) or USUAL.get(port) or "A macOS service"
            elif "/Python.app/" in path or runner(path): app = os.path.basename(path) if "/Python.app/" not in path else "Python"
            home = os.path.expanduser("~"); short = "" if project in ("", "/", home) or "/Library/" in project or project.startswith(("/Applications/", "/private/var/", "/System/")) else os.path.basename(project)
            guests = {}
            for lh, lp, fh, fp, other in there:
                if lp == port and other == pid: v = self.visitor(fh, fp, at, mine); guests[v] = guests.get(v, 0) + 1
            by = [x for x in self.e.procs.chain(pid) if x != app][:3] if pid in self.e.procs.parents else []; agent = self.agent(pid)
            out.append(dict(pid=pid, port=port, app=app, reach=how, usual=USUAL.get(port, "") if USUAL.get(port) != app else "", folder=short, by=by, since=b[1] if b else 0, session=agent, sharing=port in SHARING and system,
                            guests=[dict(name=k, n=v) for k, v in sorted(guests.items(), key=lambda x: -x[1])][:8], me=pid == own, can=project != ROOT and self.may_stop(pid, path, b, short, agent)))
        order = dict(network=0, own=1, mac=2); out.sort(key=lambda r: (order[r["reach"]], r["port"]))
        return dict(ports=out, firewall=getattr(getattr(self.e, "access", None), "firewall", None))

    def agent(self, pid):
        """The Claude session that started it, if one did."""
        g = getattr(self.e, "agents", None)
        try: got = g.owner(pid) if g else None
        except Exception: got = None
        if not got or pid in g.live: return None
        r = self.e.s.q("SELECT id, title, folder FROM agent_sessions WHERE id=?", got[0]); return dict(id=got[0], title=g.title(r[0])) if r else None

    def may_stop(self, pid, path, b, short, session):
        """Only servers of yours that run in a project folder or were started by an agent. Never a part of macOS, an app, a database or this program."""
        name = re.sub(r"[\d.]+$", "", os.path.basename(path)); return bool(b) and pid not in (0, 1, os.getpid()) and not path.startswith(SEALED) and (name in SERVERS or "/Python.app/" in path) and bool(short or session)

    def stop(self, pid, port, since, kill=os.kill):
        """Asks one server to end. The number of a process can be used again, so it must be the same one that was shown, still holding that port."""
        if not all(type(x) is int for x in (pid, port, since)): return None
        try: rows = self.view()["ports"]
        except (OSError, subprocess.SubprocessError): return dict(error="Could not check the port.")
        r = next((x for x in rows if x["pid"] == pid and x["port"] == port), None)
        if not r or r["since"] != since: return dict(error="It is no longer running.")
        if not r["can"] or self.user(pid) != os.getuid(): return dict(error="Only a server of your own can be stopped from here.")
        try: kill(pid, signal.SIGTERM)
        except ProcessLookupError: return dict(error="It is no longer running.")
        except PermissionError: return dict(error="macOS did not allow it.")
        self.e.s.event("ports", f"You stopped {r['app']} on port {port}"); return dict(ok=True)
