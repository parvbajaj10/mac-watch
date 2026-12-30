"""Where the facts come from. No source here needs admin rights.
  nettop       every live connection of every app: address, bytes, round trip time
  control log  which app used the mic, camera, screen or location
  snitch file  Little Snitch's own log, only if the optional admin helper is installed"""
import csv, glob, io, ipaddress, json, os, pty, re, subprocess, threading, time

COLS = "interface,state,bytes_in,bytes_out,rtt_avg"
SNITCH_DIR = "/Library/Application Support/mac-watch"
from .apps import app_name


def split_addr(s, v6):
    host, _, port = s.rpartition("." if v6 else ":")
    return host.split("%")[0], int(port) if port.isdigit() else 0


def public(ip):
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    if a.version == 6 and a.ipv4_mapped:
        a = a.ipv4_mapped
    return a.is_global and not a.is_multicast


class NettopParser:
    """Feed it lines; it yields one list of connections per sample. nettop counters are totals,
    so each connection's previous totals are kept and only the change is reported."""
    def __init__(self):
        self.prev, self.cur, self.rows, self.pid, self.first, self.started = {}, {}, [], None, True, False

    def feed(self, line):
        line = line.strip()
        if not line:
            return None
        if line.startswith(",interface,"):
            done = self._finish() if self.started else None
            self.started = True
            return done
        p = (line[:-1] if line.endswith(",") else line).rsplit(",", 5)
        if len(p) != 6:
            return None
        name, _, state, bi, bo, rtt = p
        if "<->" not in name:
            short, _, pid = name.rpartition(".")
            self.pid = (int(pid), short) if pid.isdigit() else None
            return None
        if not self.pid:
            return None
        proto, _, ends = name.partition(" ")
        remote, port = split_addr(ends.split("<->")[1], proto.endswith("6"))
        if not public(remote):
            return None
        bi, bo = int(bi or 0), int(bo or 0)
        key = (self.pid[0], name)
        old = self.prev.get(key)
        self.cur[key] = (bi, bo)
        new = old is None
        if new and self.first:
            din = dout = 0                          # already open when we started: do not count its past
        elif new or bi < old[0] or bo < old[1]:
            din, dout = bi, bo
        else:
            din, dout = bi - old[0], bo - old[1]
        m = re.match(r"([\d.]+) ms", rtt)
        if new or din or dout:
            self.rows.append(dict(pid=self.pid[0], short=self.pid[1], ip=remote, port=port, proto="udp" if proto.startswith("quic") else proto[:3],     # QUIC runs over UDP, which is what Little Snitch calls it
                                 
                                  bin=din, bout=dout, conns=int(new and not self.first), denied=0, state=state,
                                  rtt=float(m.group(1)) if m and float(m.group(1)) > 0 else None))
        return None

    def _finish(self):
        rows, self.rows = self.rows, []
        self.prev, self.cur, self.first = self.cur, {}, False
        return rows


# nettop runs under a tiny shell that waits on a pipe from us. If mac-watch ends for any reason, even a crash, the pipe
# closes and nettop is stopped with it. It also gets an input that stays open: with a closed one it spins at full CPU.
GUARD = 'exec 5<&0 0</dev/null; "$@" <&3 4>&- 5<&- & n=$!; trap "kill $n" TERM; read -r _ <&5; kill $n; wait $n'


def nettop(on_sample, stop, seconds=2):
    """A pseudo terminal makes nettop hand over each sample at once instead of in large blocks."""
    while not stop.is_set():
        parent, child = pty.openpty()
        idle_in, idle_out = os.pipe()
        cmd = ["/usr/bin/nettop", "-L", "0", "-s", str(seconds), "-n", "-x", "-t", "external", "-J", COLS]
        proc = subprocess.Popen(["/bin/sh", "-c", "exec 3<&%d 4>&%d; %s" % (idle_in, idle_out, GUARD), "sh", *cmd],
                                stdin=subprocess.PIPE, stdout=child, stderr=subprocess.DEVNULL, pass_fds=(idle_in, idle_out))
        os.close(child); os.close(idle_in); os.close(idle_out)
        parser = NettopParser()
        try:
            with io.open(parent, "r", encoding="utf-8", errors="replace", newline=None) as f:
                for line in f:
                    if stop.is_set():
                        break
                    rows = parser.feed(line)
                    if rows is not None:
                        on_sample(rows)
        except OSError:
            pass                                    # the pseudo terminal closes when nettop ends
        finally:
            proc.stdin.close(); proc.wait()
        stop.wait(3)


def location(on_place, stop, path):
    """Reads the city level position that the Mac Watch companion app writes."""
    seen = None
    while not stop.wait(3):
        try:
            at = os.path.getmtime(path)
            if at == seen:
                continue
            with open(path) as f:
                p = json.load(f)
            seen = at
            if -90 <= p["lat"] <= 90 and -180 <= p["lon"] <= 180:
                on_place(float(p["lat"]), float(p["lon"]), str(p["label"]) or "Here")
        except (OSError, ValueError, KeyError, TypeError):
            continue


SENSORS = {"mic": "microphone", "cam": "camera", "scr": "screen", "loc": "location", "aud": "system audio"}


def sensor_changes(message, active):
    m = re.search(r"changed to (\[.*\])", message)
    if not m:
        return [], [], active
    now = set(json.loads(m.group(1)))
    return sorted(now - active), sorted(active - now), now


def sensors(on_use, stop):
    pred = ('subsystem == "com.apple.controlcenter" AND category == "sensor-indicators" '
            'AND eventMessage BEGINSWITH "Active activity attributions changed to"')
    while not stop.is_set():
        proc = subprocess.Popen(["/usr/bin/log", "stream", "--style", "ndjson", "--predicate", pred],
                                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
        threading.Thread(target=lambda p=proc: (stop.wait(), p.terminate()), daemon=True).start()
        active, began = set(), time.monotonic()
        for line in proc.stdout:
            try:
                new, gone, active = sensor_changes(json.loads(line).get("eventMessage", ""), active)
            except ValueError:
                continue
            for item in new:
                kind, _, app = item.partition(":")
                on_use(SENSORS.get(kind, kind), app)
            for item in gone:
                kind, _, app = item.partition(":")
                on_use(SENSORS.get(kind, kind), app, end=True)
        proc.wait()
        if not stop.is_set() and time.monotonic() - began < 30: raise RuntimeError("macOS closed its log at once")
        stop.wait(5)


def own_tool(app, tool):
    """True when an app ran a separate program, such as Terminal running curl. Parts of the app itself do not count."""
    m = re.match(r"(.+?\.app)/", app or "")
    return bool(tool) and tool != app and not tool.startswith("/System/") and not (m and tool.startswith(m.group(1) + "/")) and app_name(tool) != app_name(app)


def micro_event(line):
    """('camera', device name, True) from Micro Snitch's activity log, or None."""
    m = re.search(r"(Audio|Video) Device (became active|became inactive|found \(active\)): (.+)$", line.strip())
    return m and ("camera" if m.group(1) == "Video" else "microphone", m.group(3), "inactive" not in m.group(2))


def micro_snitch(on_device, stop, path=os.path.expanduser("~/Library/Logs/Micro Snitch.log")):
    """Micro Snitch sees the device itself switch on, even when macOS does not say which app did it."""
    f, node = None, None
    while not stop.wait(2):
        try:
            st = os.stat(path)
            if st.st_ino != node or f and st.st_size < f.tell():
                first = node is None
                f, node = open(path, encoding="utf-8", errors="replace"), st.st_ino
                if first: f.seek(0, 2)
            for line in f:
                ev = micro_event(line)
                if ev: on_device(*ev)
            on_device(None, None, None)            # lets the engine settle earlier events
        except OSError:
            continue


def snitch_rows(lines):
    """Little Snitch 'log-traffic' CSV, columns as documented by its maker."""
    for r in csv.DictReader(lines):
        try:
            path, tool = r["parentAppExecutable"] or r["connectingExecutable"], r["connectingExecutable"]
            if r["direction"] and r["direction"].lower().startswith("in"):
                # Something reached this Mac. Only real connections count, not the constant device discovery chatter.
                if r["protocol"] == "6" and int(r["connectCount"] or 0) and not r["ipAddress"].startswith(("127.", "::1")):
                    yield dict(incoming=True, ts=r["date"], path=path, ip=r["ipAddress"].split("%")[0], host=r["remoteHostname"] or "", port=int(r["port"] or 0), conns=int(r["connectCount"]))
                continue
            ip = "" if r["ipAddress"] == "Private Relay" else r["ipAddress"] or ""      # iCloud hides the address, the name is still known
            if ip and not public(ip):
                continue
            if not ip and not r["remoteHostname"]:
                continue
            proto = {"6": "tcp", "17": "udp"}.get(r["protocol"], r["protocol"].lower())
            yield dict(ts=r["date"], path=path, tool=tool if own_tool(path, tool) else "", ip=ip, host=r["remoteHostname"] or "", port=int(r["port"] or 0),
                       proto=proto, bin=int(r["byteCountIn"] or 0), bout=int(r["byteCountOut"] or 0),
                       conns=int(r["connectCount"] or 0), denied=int(r["denyCount"] or 0), rtt=None)
        except (KeyError, ValueError, TypeError, AttributeError):
            continue


def when(text):
    """Little Snitch writes UTC, like 2026-12-28T14:56:40Z. Without a zone it is this Mac's own time."""
    from datetime import datetime, timezone
    d = datetime.fromisoformat(text.strip()[:19])
    return int((d.replace(tzinfo=timezone.utc) if text.strip().endswith("Z") else d).timestamp())


class Tail:
    """Reads the whole lines added to a file. A half-written line waits for its other half."""
    def __init__(self, path):
        self.f, self.rest = open(path, "rb"), b""

    def lines(self):
        data = self.rest + self.f.read(); cut = data.rfind(b"\n") + 1
        self.rest = data[cut:]
        return data[:cut].decode("utf-8", "replace").splitlines(True)


def young(line, since):
    try: return when(line.split(",", 1)[0].strip('"')) >= since
    except ValueError: return False


def newest(folder):
    """By the moment the file was made: names hold local time, which jumps back when travelling."""
    at = []
    for p in glob.glob(os.path.join(folder, "traffic-*.csv")):
        try: at.append((os.stat(p).st_birthtime, p))
        except OSError: continue                    # the helper removes old files
    return max(at)[1] if at else None


def missed(since, until, folder=SNITCH_DIR):
    """[(time, rows)] that Little Snitch logged between two moments, like the minutes between login and the start of Mac Watcher."""
    out = {}
    for p in glob.glob(os.path.join(folder, "traffic-*.csv")):
        try:
            if os.stat(p).st_mtime <= since: continue
            with open(p, encoding="utf-8", errors="replace") as f:
                for r in snitch_rows(f):
                    try: ts = when(r["ts"])
                    except ValueError: continue
                    if since < ts < until: out.setdefault(ts, []).append(r)
        except OSError: continue                    # the helper removes old files
    return sorted(out.items())


def snitch(on_sample, stop, folder=SNITCH_DIR, every=2, since=None):
    """Follows the newest file the admin helper writes. Does nothing if the helper is not installed.
    since: the newest file is counted from this moment on. What came before was caught up already.
    on_sample is called only when Little Snitch wrote something: silence is told apart from 'nothing happened' elsewhere."""
    current = tail = header = None
    while not stop.wait(every):
        try:
            p = newest(folder)
            if p is None: continue
            changed = p != current
            if changed:
                if tail and header:                 # first read what the old file still had
                    last = tail.lines()
                    if last: on_sample(list(snitch_rows([header] + last)), upto=when(last[-1].split(",")[0].strip('"')))
                first, tail, header, current = current is None, Tail(p), None, p
            got = tail.lines()
            if header is None:
                if not got: continue                # the file was made a moment ago and its first line is not there yet
                header, got = got[0], got[1:]
                on_sample([], fresh=not first)
                if first: got = [] if since is None else [l for l in got if young(l, since)]
            if got: on_sample(list(snitch_rows([header] + got)))
        except (OSError, ValueError):
            current = tail = header = None
