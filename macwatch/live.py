"""An iPhone's or iPad's traffic while you look at it, read from the device itself by a Mac it trusts.

By cable: iOS's own packet recorder, so apps, addresses and amounts. Only the headers are used; nothing of the content is kept.
Over the same Wi-Fi: iOS refuses that recorder, so this reads the data-use lines of the device's own log: apps and amounts, no places.
From anywhere, if you let the device use this Mac as its Tailscale exit node: its traffic then passes through here, so places and amounts are
seen, but not which app it was. That is a guess from what the cable showed before, and is always marked as one.
It runs only while somebody has that device open on the page."""
import collections, ipaddress, json, os, plistlib, re, select, socket, ssl, struct, subprocess, tempfile, threading, time
from datetime import datetime
from .devices import APP, kind, tailscale
from .phone import app as bundle_name

MUX, LOCKDOWN, WATCH, STEP = "/var/run/usbmuxd", 62078, 30, 2
OURS = {"diagnosticd", "lockdownd", "heartbeatd", "remotepairingdeviced", "os_trace_relay", "syslog_relay", "usbmuxd", "pcapd", "mobile_installation_proxy"}
OURS16 = {n[:16] for n in OURS}      # busy only because this Mac is asking
SYSTEM = {"mDNSResponder": "Site lookups", "apsd": "Notifications", "cloudd": "iCloud", "bird": "iCloud Drive", "backupd": "iCloud Backup", "nsurlsessiond": "Background downloads", "CommCenter": "Mobile network", "IPNExtension": "Tailscale",
          "maild": "Mail", "mobileassetd": "System downloads", "softwareupdateservicesd": "Software Update", "locationd": "Location", "geod": "Maps", "imagent": "Messages", "identityservicesd": "iMessage and FaceTime", "trustd": "Certificate checks",
          "timed": "Clock", "findmydeviced": "Find My", "findmylocated": "Find My", "searchpartyd": "Find My", "itunesstored": "App Store", "appstored": "App Store", "akd": "Apple Account", "sharingd": "AirDrop and Handoff", "rapportd": "Nearby devices",
          "com.apple.WebKit": "Safari and web pages", "photolibraryd": "Photos", "cloudphotod": "iCloud Photos", "wifid": "Wi-Fi", "configd": "Network settings", "networkextension": "Tailscale", "network-extension": "Tailscale", "coreduetd": "Siri suggestions"}
USAGE = re.compile(rb"Data Usage for (.+?) on flow \d+ - WiFi in/out: \d+/\d+, WiFi delta_in/delta_out: (\d+)/(\d+), Cell in/out: \d+/\d+, Cell delta_in/delta_out: (\d+)/(\d+)")


class Idle(Exception): pass
class Refused(Exception): pass


class Pipe:
    """Reads whole messages. A quiet moment never loses half of one."""
    def __init__(self, sock, wait=3): self.s, self.b = sock, bytearray(); sock.settimeout(wait)

    def need(self, n):
        while len(self.b) < n:
            try: c = self.s.recv(65536)
            except (socket.timeout, ssl.SSLWantReadError): raise Idle()
            if not c: raise ConnectionError("closed")
            self.b += c

    def take(self, n): self.need(n); d = bytes(self.b[:n]); del self.b[:n]; return d

    def plist(self):
        self.need(4); n = struct.unpack(">I", self.b[:4])[0]
        if n > 16_000_000: raise ConnectionError("too long")
        self.need(4 + n); return plistlib.loads(self.take(4 + n)[4:])

    def entry(self):
        self.need(5); n = struct.unpack("<I", self.b[1:5])[0]
        if self.b[0] != 2 or n > 4_000_000: raise ConnectionError("not a log entry")
        self.need(5 + n); return self.take(5 + n)[5:]

    def ask(self, **m): self.send(m); return self.wait(self.plist)
    def send(self, m): b = plistlib.dumps(m); self.s.sendall(struct.pack(">I", len(b)) + b)

    def wait(self, read, secs=10):
        end = time.time() + secs
        while True:
            try: return read()
            except Idle:
                if time.time() > end: raise ConnectionError("no answer")


class Mux:
    """macOS's own service for attached devices."""
    def __init__(self): self.s = socket.socket(socket.AF_UNIX); self.s.settimeout(6); self.s.connect(MUX)

    def ask(self, **m):
        b = plistlib.dumps(dict(ClientVersionString="mac-watch", ProgName="mac-watch", kLibUSBMuxVersion=3, **m)); self.s.sendall(struct.pack("<IIII", len(b) + 16, 1, 8, 1) + b); o = b""
        while len(o) < 16 or len(o) < struct.unpack("<I", o[:4])[0]:
            c = self.s.recv(65536)
            if not c: raise ConnectionError("closed")
            o += c
        return plistlib.loads(o[16:])


def attached():
    m = Mux()
    try: return [(d["DeviceID"], d["Properties"]["SerialNumber"]) for d in m.ask(MessageType="ListDevices").get("DeviceList", []) if d["Properties"].get("ConnectionType") == "USB"]
    finally: m.s.close()


def record(udid):
    m = Mux()
    try: r = m.ask(MessageType="ReadPairRecord", PairRecordID=udid).get("PairRecordData")
    finally: m.s.close()
    return plistlib.loads(r) if r else None


def by_cable(did):
    def dial(port):
        m = Mux(); r = m.ask(MessageType="Connect", DeviceID=did, PortNumber=socket.htons(port))
        if r.get("Number"): m.s.close(); raise ConnectionError("refused")
        return m.s
    return dial


class Link:
    """A session with one device. Both sides prove who they are: this Mac with its pairing key, the device with the certificate it gave when you tapped Trust."""
    def __init__(self, dial, rec):
        self.dial, self.rec, self.open, self.lock = dial, rec, [], threading.Lock()
        c = self.ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT); c.check_hostname = False; c.verify_mode = ssl.CERT_NONE      # the certificate is compared below instead
        fd, p = tempfile.mkstemp()
        try:
            with os.fdopen(fd, "wb") as f: f.write(rec["HostCertificate"] + b"\n" + rec["HostPrivateKey"])
            c.load_cert_chain(p)
        finally: os.unlink(p)
        try:
            s = self.keep(dial(LOCKDOWN)); r = Pipe(s).ask(Label="mac-watch", Request="StartSession", HostID=rec["HostID"], SystemBUID=rec["SystemBUID"])
            if r.get("Error"): raise Refused(r["Error"])
            self.main = Pipe(self.secure(s))
        except BaseException: self.close(); raise

    def keep(self, s): self.open.append(s); return s

    def secure(self, s):
        s.settimeout(8); s = self.keep(self.ctx.wrap_socket(s))
        if s.getpeercert(True) != ssl.PEM_cert_to_DER_cert(self.rec["DeviceCertificate"].decode()): raise Refused("NotThisDevice")
        return s

    def start(self, name):
        with self.lock: r = self.main.ask(Label="mac-watch", Request="StartService", Service=name)
        if r.get("Error"): raise Refused(r["Error"])
        s = self.keep(self.dial(r["Port"])); return Pipe(self.secure(s) if r.get("EnableServiceSSL") else s)

    def close(self):
        for s in self.open:
            try: s.close()
            except OSError: pass


def packet(x):
    """(interface, out?, app, IP packet) from one recorder message."""
    head, pre = struct.unpack(">I", x[:4])[0], struct.unpack(">I", x[17:21])[0]
    text = lambda b: b.split(b"\0")[0].decode("utf-8", "replace")
    return text(x[25:41]), x[12] == 1, text(x[70:87]) or text(x[45:62]), x[head + pre:]


def parts(b):
    """(source, destination, protocol, rest, length) of an IP packet, or None."""
    if len(b) >= 20 and b[0] >> 4 == 4:
        h = (b[0] & 15) * 4; return str(ipaddress.IPv4Address(b[12:16])), str(ipaddress.IPv4Address(b[16:20])), b[9], b[h:] if not struct.unpack(">H", b[6:8])[0] & 0x1fff else b"", struct.unpack(">H", b[2:4])[0]
    if len(b) >= 40 and b[0] >> 4 == 6: return str(ipaddress.IPv6Address(b[8:24])), str(ipaddress.IPv6Address(b[24:40])), b[6], b[40:], 40 + struct.unpack(">H", b[4:6])[0]


def clean(name):
    n = name.lower().rstrip("."); return n if re.fullmatch(r"[a-z0-9_-]+(\.[a-z0-9_-]+)+", n) and len(n) < 254 else ""


def answers(d):
    """(name asked for, addresses) in a DNS reply."""
    try:
        if not d[2] & 128: return "", []
        q, n = struct.unpack(">HH", d[4:8]); i, name, out = 12, "", []
        def skip(i):
            w = []
            while True:
                c = d[i]
                if c >= 192: return i + 2, w
                if not c: return i + 1, w
                w.append(d[i + 1:i + 1 + c].decode("ascii", "replace")); i += 1 + c
        for _ in range(q): i, w = skip(i); name = name or ".".join(w); i += 4
        for _ in range(n):
            i, _w = skip(i); t, _c, _ttl, size = struct.unpack(">HHIH", d[i:i + 10]); i += 10
            if t in (1, 28) and size in (4, 16): out.append(str(ipaddress.ip_address(d[i:i + size])))
            i += size
        return clean(name), out
    except (IndexError, struct.error, ValueError): return "", []


def server_name(d):
    """The site name at the start of an encrypted connection. It is sent readable."""
    try:
        if d[0] != 22 or d[5] != 1: return ""
        i = 43; i += 1 + d[i]; i += 2 + struct.unpack(">H", d[i:i + 2])[0]; i += 1 + d[i]; end = i + 2 + struct.unpack(">H", d[i:i + 2])[0]; i += 2
        while i + 4 <= min(end, len(d)):
            t, n = struct.unpack(">HH", d[i:i + 4]); i += 4
            if t == 0: k = struct.unpack(">H", d[i + 3:i + 5])[0]; return clean(d[i + 5:i + 5 + k].decode("ascii", "replace")) if len(d) >= i + 5 + k else ""      # half a name would be another site
            i += n
    except (IndexError, struct.error): pass
    return ""


class Hellos:
    """The first message of a secure connection often comes in two pieces, with the site's name in the second. This puts them together."""
    def __init__(self): self.open = collections.OrderedDict()

    def name(self, flow, rest):
        """flow: the two ends. rest: a TCP packet going out."""
        if len(rest) <= 20: return ""
        seq, d = struct.unpack(">I", rest[4:8])[0], rest[(rest[12] >> 4) * 4:]
        at, got = self.open.get(flow) or (seq, None); off = (seq - at) & 0xffffffff
        if got is None or off > 16384:
            if len(d) < 6 or d[0] != 22 or d[5] != 1: return ""
            if len(d) >= 5 + struct.unpack(">H", d[3:5])[0]: return server_name(d)
            at, got, off = seq, {}, 0; self.open[flow] = at, got
            if len(self.open) > 200: self.open.popitem(last=False)
        if d: got[off] = max(d, got.get(off, b""), key=len)
        whole = b""
        for o in sorted(got):
            if o > len(whole): break                # a piece in between is still on its way
            whole += got[o][len(whole) - o:]
        n = server_name(whole)
        if n or len(whole) >= 5 + struct.unpack(">H", whole[3:5])[0] or len(got) > 12: del self.open[flow]
        return n


def routed(d):
    """The IP packet inside one record of Tailscale's own capture, or b''. Before it: its direction, and two addresses that may be empty."""
    if len(d) < 4 or d[0] == 254: return b""      # 254: Tailscale talking to itself
    i = 3 + d[2]; return d[i + 1 + d[i]:] if i < len(d) else b""


TAILNET = ipaddress.ip_network("100.64.0.0/10"), ipaddress.ip_network("fd7a:115c:a1e0::/48")
UNSURE, PROBABLY = "App not known", ", probably"


# Rented by thousands of companies, so the main domain says nothing about the app.
SHARED = {"cloudfront.net", "amazonaws.com", "akamaiedge.net", "akamai.net", "akamaihd.net", "akadns.net", "edgekey.net", "edgesuite.net", "fastly.net", "cloudflare.net", "cloudflare.com", "azureedge.net", "azure.com", "windows.net", "trafficmanager.net",
          "googleapis.com", "gstatic.com", "googleusercontent.com", "google.com", "firebaseio.com", "app-measurement.com", "crashlytics.com", "apple.com", "icloud.com", "aaplimg.com", "apple-dns.net", "mzstatic.com", "herokuapp.com", "sentry.io", "branch.io", "appsflyer.com"}


def main_domain(host):
    w = host.split("."); n = 3 if len(w) > 2 and len(w[-1]) == 2 and w[-2] in ("co", "com", "net", "org", "gov", "ac") else 2
    d = ".".join(w[-n:]); return "" if d in SHARED else d


class Guess:
    """Which app this probably was: the only one the cable ever showed using this site, on any of your devices."""
    def __init__(self, rows):
        self.host, self.domain = collections.defaultdict(set), collections.defaultdict(set)
        for r in rows:
            if r["app"] == UNSURE or r["app"].endswith(PROBABLY): continue
            self.host[r["host"]].add(r["app"])
            if main_domain(r["host"]): self.domain[main_domain(r["host"])].add(r["app"])

    def app(self, host):
        who = self.host.get(host) or self.domain.get(main_domain(host)) or ()
        return next(iter(who)) + PROBABLY if len(who) == 1 else UNSURE


class Tap:
    """Tailscale's capture of what passes through this Mac's tunnel. Needs no admin rights and is read in memory only."""
    def __init__(self, command=(APP, "debug", "capture", "--o", "-")):
        self.p, self.b, self.head = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, stdin=subprocess.DEVNULL, env={**os.environ, "TAILSCALE_BE_CLI": "1"}), bytearray(), False

    def need(self, n):
        while len(self.b) < n:
            if not select.select([self.p.stdout], [], [], 1)[0]: raise Idle
            x = os.read(self.p.stdout.fileno(), 1 << 16)
            if not x: raise OSError("the capture ended")
            self.b += x

    def read(self):
        if not self.head:
            self.need(24)
            if self.b[:4] != b"\xd4\xc3\xb2\xa1": raise OSError("not a capture")
            del self.b[:24]; self.head = True
        self.need(16); n = struct.unpack("<I", self.b[8:12])[0]
        if n > 1 << 20: raise OSError("not a capture")
        self.need(16 + n); d = bytes(self.b[16:16 + n]); del self.b[:16 + n]; return d

    def close(self):
        self.p.terminate()
        try: self.p.wait(3)
        except subprocess.TimeoutExpired: self.p.kill(); self.p.wait()
        self.p.stdout.close()


def exit_addresses(device, ask=tailscale):
    """The device's own Tailscale addresses, if this Mac offers to be an exit node. Else nothing."""
    r = ask("status", "--json"); s = json.loads(r.stdout) if r and r.returncode == 0 else {}; me = s.get("Self") or {}
    if not me.get("ExitNodeOption"): return set()
    return next((set(p.get("TailscaleIPs") or ()) for p in (s.get("Peer") or {}).values() if p.get("UserID") == me.get("UserID") and p.get("Online") and kind(p) == device), set())


class Names:
    """What a device calls its own apps."""
    def __init__(self, apps=()):
        self.id = {a["CFBundleIdentifier"]: a.get("CFBundleDisplayName") or bundle_name(a["CFBundleIdentifier"]) for a in apps if a.get("CFBundleIdentifier")}
        self.exe = {a["CFBundleExecutable"][:16]: self.id[a["CFBundleIdentifier"]] for a in apps if a.get("CFBundleExecutable") and a.get("CFBundleIdentifier")}

    def process(self, p):
        if p in SYSTEM: return SYSTEM[p]
        return self.exe.get(p[:16]) or next((v for k, v in SYSTEM.items() if len(k) > 8 and p.startswith(k[:15])), None) or p[:40] or "iOS"

    def usage(self, text):
        """The log writes 'com.apple.backupd(viaNEHelper) (delegation: com.apple.nsurlsessiond)'."""
        b = text.split("(")[0].strip() or (re.search(r"delegation: ([\w.-]+)", text) or [0, ""])[1]; k = b
        while k.count(".") > 1 or k in self.id:
            if k in self.id: return self.id[k]
            k = k.rsplit(".", 1)[0]
        return self.process(b.split(".")[-1]) if b.startswith("com.apple.") or "." not in b or b.endswith("extension") else bundle_name(b)


def address(device, ask=tailscale):
    """The device's address on this Wi-Fi. Tailscale already knows it, and knows that it is your device."""
    def look():
        r = ask("status", "--json"); s = json.loads(r.stdout) if r and r.returncode == 0 else {}
        for p in (s.get("Peer") or {}).values():
            if p.get("UserID") == s["Self"].get("UserID") and p.get("Online") and kind(p) == device:
                a = (p.get("CurAddr") or "").rsplit(":", 1)[0].strip("[]")
                try: near = ipaddress.ip_address(a).is_private
                except ValueError: near = False
                return p["TailscaleIPs"][0], a if near else ""
        return "", ""
    ts, near = look()
    if ts and not near: ask("ping", "-c", "3", "--timeout", "2s", ts); near = look()[1]
    return near


class Live:
    def __init__(self, engine): self.e, self.lock, self.asked, self.state, self.busy, self.new, self.seq, self.blocked = engine, threading.Lock(), {}, {}, set(), collections.deque(maxlen=400), 0, False      # blocked: Tailscale's capture could not be read

    # ---- what the page asks ----
    def look(self, device):
        with self.lock:
            self.asked[device] = time.time()
            if device in self.busy: return
            self.busy.add(device)
        threading.Thread(target=self.run, args=(device,), daemon=True).start()

    def wanted(self, device): return time.time() - self.asked.get(device, 0) < WATCH

    def run(self, device):
        try:
            while self.wanted(device):
                try: self.connect(device)
                except Refused as x: self.say(device, {"PasswordProtected": "locked", "InvalidHostID": "trust", "NotThisDevice": "away"}.get(str(x), "wait"))
                except (OSError, ValueError, KeyError, IndexError, struct.error, plistlib.InvalidFileException): self.say(device, "wait")
                time.sleep(3)
        finally:
            with self.lock: self.busy.discard(device); self.state.pop(device, None)

    def say(self, device, why, mode=None): self.state[device] = dict(mode=mode, why=why)

    def connect(self, device):
        known = self.e.s.get("phones") or {}
        for did, udid in attached():
            dial = by_cable(did); s = dial(LOCKDOWN)
            try: cls = Pipe(s).ask(Label="mac-watch", Request="GetValue", Key="DeviceClass").get("Value")
            finally: s.close()
            if {"iPhone": "phone", "iPad": "iPad"}.get(cls) != device: continue
            rec = record(udid)
            if not rec: return self.say(device, "trust")
            link = Link(dial, rec)
            if known.get(device) != udid: self.e.s.set("phones", {**known, device: udid})
            try: return self.cable(device, link)
            finally: link.close()
        try:
            if self.through(device): return
        except (OSError, ValueError, IndexError, struct.error): self.blocked = (self.state.get(device) or {}).get("mode") != "mac"      # Tailscale may change its capture any day. The same Wi-Fi still works
        if device not in known: return self.say(device, "setup")
        rec = record(known[device])
        if not rec: return self.say(device, "setup")
        ip = address(device)
        if not ip: return self.say(device, "away")
        link = Link(lambda port: socket.create_connection((ip, port), 6), rec)
        try: self.wifi(device, link)
        finally: link.close()

    def names(self, link):
        p, out = link.start("com.apple.mobile.installation_proxy"), []
        p.send(dict(Command="Browse", ClientOptions=dict(ApplicationType="Any", ReturnAttributes=["CFBundleIdentifier", "CFBundleExecutable", "CFBundleDisplayName"])))
        while True:
            r = p.wait(p.plist); out += r.get("CurrentList", [])
            if r.get("Status") != "BrowsingApplications": return Names(out)

    def pump(self, device, read, add):
        """Reads until nobody looks any more, and writes what it saw every two seconds."""
        got, at = {}, time.time()
        try:
            while self.wanted(device):
                try: add(read(), got)
                except Idle: pass
                if time.time() - at >= STEP: self.save(device, got); got, at = {}, time.time()
        finally: self.save(device, got)

    def cable(self, device, link):
        names, hosts, hello = self.names(link), collections.OrderedDict(), Hellos(); p = link.start("com.apple.pcapd"); self.say(device, "", "cable")
        def add(x, got):
            if not isinstance(x, bytes) or len(x) < 95: return
            face, out, proc, b = packet(x); q = parts(b)
            if not q or face.startswith("lo") or proc[:16] in OURS16: return
            src, dst, proto, rest, size = q; far = dst if out else src
            if len(rest) >= 8:
                if proto == 17 and rest[:2] == b"\0\x35":
                    name, ips = answers(rest[8:])
                    for ip in ips if name else (): hosts[ip] = name
                elif proto == 6 and out and rest[2:4] == b"\x01\xbb":
                    name = hello.name((src, far, rest[:4]), rest)
                    if name: hosts[far] = name
                while len(hosts) > 4000: hosts.popitem(last=False)
            if not face.startswith(("en", "pdp_ip")) or far == "255.255.255.255": return      # traffic inside a tunnel would be counted twice
            a = ipaddress.ip_address(far)
            if a.is_multicast or a.is_link_local or a.is_unspecified: return      # devices on the network saying hello to each other
            g = got.setdefault((names.process(proc), far), [0, 0, ""]); g[0 if out else 1] += size; g[2] = hosts.get(far, "")
        self.pump(device, p.plist, add)

    def through(self, device, tap=Tap, own=None, wait=6, quiet=60):
        """True once it has watched the device through this Mac, False when the device is not using it as its exit node."""
        own = exit_addresses(device) if own is None else own
        if not own: return False
        t, hosts, half, seen, hello = tap(), collections.OrderedDict(), {}, [0], Hellos(); began, awake = time.time(), []
        guess = Guess(self.e.s.q("SELECT DISTINCT app, host FROM phone_flow WHERE host<>''"))
        def name(ip, host):
            if host:
                hosts[ip] = host; hosts.move_to_end(ip)
                while len(hosts) > 4000: hosts.popitem(last=False)
        def add(x, got):
            q = parts(routed(x))
            if not q: return
            src, dst, proto, rest, size = q; out = src in own; far = dst if out else src
            if not out and dst not in own or len(rest) < 8: return
            body = rest[8:] if proto == 17 else rest[(rest[12] >> 4) * 4:] if proto == 6 and len(rest) > 20 else b""
            if not out and proto == 17 and rest[:2] == b"\0\x35": h, ips = answers(body); [name(i, h) for i in ips]
            a = ipaddress.ip_address(far)
            if any(a in n for n in TAILNET if n.version == a.version):          # it asks this Mac for names, as plain web requests inside the tunnel
                k = rest[:4]
                if not out and body.startswith(b"HTTP/1.1 200") and b"application/dns-message" in body[:600]:
                    d = body.partition(b"\r\n\r\n")[2]
                    if not d: half[k] = True
                else: d = body if body and half.pop(k, None) else b""
                if len(half) > 200: half.clear()
                if len(d) > 12: h, ips = answers(d); [name(i, h) for i in ips]
                return
            if a.is_multicast or a.is_link_local or a.is_unspecified or a.is_private: return
            if proto == 6 and out and rest[2:4] == b"\x01\xbb": name(far, hello.name((src, far, rest[:4]), rest))
            if not seen[0]:
                self.say(device, "", "mac"); self.blocked = False
                awake.append(subprocess.Popen(["/usr/bin/caffeinate", "-i", "-w", str(os.getpid())], stdin=subprocess.DEVNULL))      # if this Mac fell asleep the device would lose its internet
            seen[0] = time.time(); host = hosts.get(far, "")
            g = got.setdefault((guess.app(host), far), [0, 0, ""]); g[0 if out else 1] += size; g[2] = host
        def read():
            if time.time() - (seen[0] or began) > (quiet if seen[0] else wait): raise Refused("quiet")
            return t.read()
        try: self.pump(device, read, add)
        except Refused: self.blocked = False      # it works, the device is just not using it
        finally:
            t.close()
            for p in awake: p.terminate(); p.wait()
        return bool(seen[0])

    def passing(self, device, tap=Tap, own=None, wait=3):
        """Is the device's internet going through this Mac right now?"""
        own = exit_addresses(device) if own is None else own
        if not own: return False
        t, end = None, time.time() + wait
        try:
            t = tap()
            while time.time() < end:
                try: q = parts(routed(t.read())); self.blocked = False
                except Idle: continue
                if q and q[0] in own and ipaddress.ip_address(q[1]).is_global: return True
        except (OSError, ValueError, IndexError, struct.error): self.blocked = True
        finally:
            if t: t.close()
        return False

    def wifi(self, device, link):
        beat = link.start("com.apple.mobile.heartbeat")      # iOS drops a Wi-Fi session that does not answer this
        def answer():
            while True:
                try: beat.plist(); beat.send(dict(Command="Polo"))
                except Idle: continue
                except Exception: return
        threading.Thread(target=answer, daemon=True).start()
        names = self.names(link); p = link.start("com.apple.os_trace_relay"); p.send(dict(Request="PidList")); p.wait(lambda: p.need(5)); p.take(1)
        pid = next(int(k) for k, v in p.wait(p.plist)["Payload"].items() if v.get("ProcessName") == "symptomsd")
        p = link.start("com.apple.os_trace_relay"); p.send(dict(Request="StartActivity", MessageFilter=65535, Pid=pid, StreamFlags=60))
        k = struct.unpack("<I", p.wait(lambda: p.take(4)))[0]; n = int.from_bytes(p.wait(lambda: p.take(k)), "little")
        if plistlib.loads(p.wait(lambda: p.take(n))).get("Status") != "RequestSuccessful": raise Refused("log")
        self.say(device, "", "wifi")
        def add(x, got):
            m = USAGE.search(x)
            if not m: return
            who, i, o = m[1].decode("utf-8", "replace"), int(m[2]) + int(m[4]), int(m[3]) + int(m[5])
            if who.split("(")[0].strip() in OURS or not o + i: return
            g = got.setdefault((names.usage(who), ""), [0, 0, ""]); g[0] += o; g[1] += i
        moved = threading.Event()
        def ask():      # you chose this Mac as exit node while the view was open
            while self.wanted(device) and not done.wait(15):
                if self.passing(device): return moved.set()
        def read():
            if moved.is_set(): raise Refused("moved")
            return p.entry()
        done = threading.Event(); threading.Thread(target=ask, daemon=True).start()
        try: self.pump(device, read, add)
        finally: done.set()

    # ---- keeping it ----
    def save(self, device, got):
        if not got: return
        e, now = self.e, int(time.time()); day = int(datetime.now().replace(hour=0, minute=0, second=0, microsecond=0).timestamp()); items, bad = [], []
        def work():
            for (app, ip), (o, i, host) in got.items():
                r = e.remote(dict(ip=ip, host="")) if ip else {}
                near = not ip or bool(r.get("near")) or ipaddress.ip_address(ip).is_private
                first = bool(ip) and not e.s.q("SELECT 1 FROM phone_flow WHERE device=? AND app=? AND remote=? LIMIT 1", device, app, ip)
                e.s.x("""INSERT INTO phone_flow VALUES(?,?,?,?,?,?,?,?,?) ON CONFLICT(device,day,app,remote) DO UPDATE SET o=o+excluded.o, i=i+excluded.i, last=excluded.last, host=CASE WHEN excluded.host<>'' THEN excluded.host ELSE host END""", device, day, app, ip, host, o, i, now, now)
                hit = e.feeds.match(ip, host) if ip else None; hit = hit if hit and hit.get("sure") else None
                if hit: bad.append((app, host or ip, hit))
                items.append(dict(app=app, out=o, **{"in": i}, near=near, first=first, bad=bool(hit), host=host, **{k: r.get(k) for k in ("lat", "lon", "city", "cc", "org")}))
        with e.lock: e.s.tx(work)
        for app, site, hit in bad: e.alert("malware-phone", "danger", app, f"{device}|{site}", f"{'Your ' + device if app == UNSURE or app.endswith(PROBABLY) else app + ' on your ' + device} contacted {site}: {hit['what'].lower()}, listed by {hit['list']}")
        with self.lock: self.seq += 1; self.new.append((self.seq, now, device, items))

    def view(self, device, after=None, look=True):
        """look: somebody has the page open, so the recording runs."""
        if look: self.look(device)
        s, e = self.e.s, self.e; day = int(datetime.now().replace(hour=0, minute=0, second=0, microsecond=0).timestamp())
        with self.lock: fresh = [x for x in self.new if x[2] == device]; seq = self.seq
        rows = s.q("SELECT p.*, r.cc, r.city, r.lat, r.lon, r.org, r.near FROM phone_flow p LEFT JOIN remotes r USING(remote) WHERE p.device=? AND p.day=? ORDER BY p.o+p.i DESC", device, day)
        old = s.q("SELECT p.app, p.host, p.o, p.i, p.last, p.remote, r.cc, r.city, r.lat, r.lon, r.org, r.near FROM phone_flow p JOIN remotes r USING(remote) WHERE p.device=? AND p.last>? AND p.remote<>'' ORDER BY p.last DESC LIMIT 600", device, day - 7 * 86400)
        apps, where, places, sites = {}, {}, {}, set()
        for r in rows:
            a = apps.setdefault(r["app"], dict(app=r["app"], o=0, i=0, sites=[])); a["o"] += r["o"]; a["i"] += r["i"]
            if not r["remote"]: continue
            sites.add(r["host"] or r["remote"]); near = r["near"] or ipaddress.ip_address(r["remote"]).is_private; cc = "~near" if near else r["cc"]
            if cc: where[cc] = where.get(cc, 0) + r["o"]
            if len(a["sites"]) < 25: a["sites"].append(dict(site=r["host"] or r["remote"], org=r["org"], cc=cc, o=r["o"], i=r["i"], last=r["last"], bad=bool((e.feeds.match(r["remote"], r["host"]) or {}).get("sure"))))
        for r in old:
            if r["lat"] is None or r["near"]: continue
            q = places.setdefault((r["lat"], r["lon"]), dict(lat=r["lat"], lon=r["lon"], cc=r["cc"], city=r["city"], org=r["org"], bytes=0, last=r["last"], bad=False, apps=[])); q["bytes"] += r["o"] + r["i"]; q["bad"] |= bool((e.feeds.match(r["remote"], r["host"]) or {}).get("sure"))
            if r["app"] not in q["apps"] and len(q["apps"]) < 4: q["apps"].append(r["app"])
        now = time.time(); busy = {}
        for _, t, _, items in fresh:
            if now - t < 60:
                for f in items: busy[f["app"]] = busy.get(f["app"], 0) + f["out"] + f["in"]
        return dict(device=device, live=self.state.get(device) or dict(mode=None, why="wait"), seq=seq, new=[f for n, _, _, items in fresh if after is not None and n > after for f in items], o=sum(r["o"] for r in rows), i=sum(r["i"] for r in rows), sites=len(sites),
                    apps=sorted(apps.values(), key=lambda a: -a["o"] - a["i"])[:60], busy=[dict(app=k, n=v) for k, v in sorted(busy.items(), key=lambda x: -x[1])[:6]], where=[dict(cc=k, o=v) for k, v in sorted(where.items(), key=lambda x: -x[1])[:7]],
                    places=sorted(places.values(), key=lambda p: -p["bytes"])[:60], placed=max((r["last"] for r in old), default=None), recent=[dict(t=r["last"], app=r["app"], site=r["host"] or r["org"] or r["remote"]) for r in sorted(rows, key=lambda r: -r["last"]) if r["remote"]][:60],
                    bad=sum(x["bad"] for a in apps.values() for x in a["sites"]))
