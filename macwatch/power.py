"""The off switch. Off means that nothing of Mac Watcher runs: no recording, no alerts, no messages, also after a restart of the Mac.
macOS itself keeps the page's address meanwhile, and starts the small door below only when somebody knocks. It can do two things: show the last view and turn everything on again."""
import base64, contextlib, ctypes, fcntl, json, os, plistlib, socket, sqlite3, subprocess, threading, time, urllib.request
from .geo import DATA, ROOT

MAIN = os.environ.get("MAC_WATCH_LABEL") or "local.mac-watch"          # another name for a trial next to the real one
DOOR, FOLDER, PROGRAM = MAIN + ".door", os.environ.get("MAC_WATCH_AGENTS") or os.path.expanduser("~/Library/LaunchAgents"), os.path.join(ROOT, "mac-watch")
FLAG, LAST = os.path.join(DATA, "off.json"), os.path.join(DATA, "last.json")
HELPER = "/Library/PrivilegedHelperTools/mac-watch-%s.sh"
DOT = base64.b64decode("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNkYPhfDwAChwGA60e6kgAAAABJRU5ErkJggg==")          # one point: the page tells by its size that this is not the real icon


def plist(label): return os.path.join(FOLDER, label + ".plist")
def ctl(*a): return subprocess.run(["/bin/launchctl", *a], capture_output=True, text=True, timeout=60)
def mine(label=""): return f"gui/{os.getuid()}" + (f"/{label}" if label else "")


def usable(port):
    """Only the real one has a switch. The demo, or a second copy at another address, would turn off the real one."""
    return port == 8787 or MAIN != "local.mac-watch"


def state():
    """{at} while it is switched off, else None."""
    try:
        with open(FLAG) as f: x = json.load(f)
        return x if isinstance(x, dict) and isinstance(x.get("at"), (int, float)) else dict(at=os.path.getmtime(FLAG))
    except ValueError: return dict(at=os.path.getmtime(FLAG))
    except OSError: return None


def write(path, text):
    with os.fdopen(os.open(path, os.O_CREAT | os.O_WRONLY | os.O_TRUNC, 0o600), "w") as f: f.write(text)


def busy(port):
    with socket.socket() as s: s.settimeout(1); return s.connect_ex(("127.0.0.1", port)) == 0


def quiet(test, most=25):
    """Waits until test() is false."""
    end = time.monotonic() + most
    while test() and time.monotonic() < end: time.sleep(.15)
    return not test()


def held(label): return ctl("print", mine(label)).returncode == 0


def keep(port, cookie):
    """The last view, taken from the running copy just before it stops."""
    try:
        r = urllib.request.Request(f"http://127.0.0.1:{port}/api/last?now=1", headers={"Cookie": cookie}); said = urllib.request.build_opener(urllib.request.ProxyHandler({})).open(r, timeout=20).read()
        if isinstance(json.loads(said), dict): write(LAST, said.decode())
    except (OSError, ValueError): pass          # an older one, or none, is no reason to keep running


def companion():
    """The small app for notifications would go on asking for a while."""
    from .server import COMPANION
    subprocess.run(["/usr/bin/pkill", "-U", str(os.getuid()), "-f", "^" + COMPANION.replace(".", r"\.")], capture_output=True)


@contextlib.contextmanager
def alone():
    """One change at a time: two devices may press the switch at the same moment."""
    with open(os.path.join(DATA, "turn.lock"), "w") as f: fcntl.flock(f, fcntl.LOCK_EX); yield


def off(port, halt, cookie=""):
    with alone(): return not state() and _off(port, halt, cookie)


def on(port, start):
    with alone(): return bool(state()) and _on(port, start)


def settle(port):
    """The Mac lost power in the middle of a change: the note says off, but the program was started. Finishes it, so that the door is there."""
    with alone():
        if state(): ctl("disable", mine(MAIN)); hang(port)


def _off(port, halt, cookie):
    keep(port, cookie); write(FLAG, json.dumps(dict(at=int(time.time()), port=port)))
    ctl("disable", mine(MAIN)); ctl("bootout", mine(MAIN)); quiet(lambda: held(MAIN)); halt(); companion(); quiet(lambda: busy(port))
    hang(port); return True


def hang(port):
    """Hands the address to macOS, which opens the door when somebody knocks."""
    os.makedirs(FOLDER, exist_ok=True)
    with open(plist(DOOR), "wb") as f:
        env = trial()
        plistlib.dump(dict(Label=DOOR, ProgramArguments=[PROGRAM, "door"] + (["--port", str(port)] if port != 8787 else []), ProcessType="Interactive", StandardErrorPath=os.path.join(DATA, "mac-watch.log"),
                           Sockets=dict(Listeners=dict(SockNodeName="127.0.0.1", SockServiceName=str(port), SockType="stream", SockFamily="IPv4")), **(dict(EnvironmentVariables=env) if env else {})), f)
    ctl("enable", mine(DOOR))
    for _ in range(20):          # without it nobody could turn it on from another device
        ctl("bootout", mine(DOOR)); r = ctl("bootstrap", mine(), plist(DOOR))
        if r.returncode == 0: return True
        time.sleep(1)
    print("macOS did not take the door:", (r.stderr or "").strip(), flush=True)


def _on(port, start):
    was = state(); ctl("disable", mine(DOOR)); ctl("bootout", mine(DOOR)); quiet(lambda: held(DOOR)); quiet(lambda: busy(port))
    from .store import Store
    s, now = Store(), int(time.time()); t = lambda x: time.strftime("%H:%M" if time.localtime(x)[:3] == time.localtime(now)[:3] else "%-d %b, %H:%M", time.localtime(x))
    s.set("offs", ((s.get("offs") or []) + [[int(was["at"]), now]])[-50:])          # what other logs say about this time is not taken in later
    if s.get("snitch_upto"): s.set("snitch_upto", now)
    s.set("alive", None); s.event("gap", f"Mac Watcher was switched off from {t(was['at'])} to {t(now)}. Nothing was recorded", now); s.db.close()
    ctl("enable", mine(MAIN))          # before the note goes: whatever happens now, one of the two starts after a restart
    for p in (FLAG, LAST):
        try: os.unlink(p)
        except OSError: pass
    start(port); return True


def trial(): return {k: os.environ[k] for k in ("MAC_WATCH_LABEL", "MAC_WATCH_DATA", "MAC_WATCH_AGENTS") if os.environ.get(k)}


def later(word, port):
    """Turning off ends the program that was asked to do it. So a job of its own does it, once: started from here, macOS would wait for it before it lets go of us."""
    label, path, log = f"{MAIN}.turn{time.time_ns()}", os.path.join(DATA, "turn.plist"), os.path.join(DATA, "mac-watch.log")
    with open(path, "wb") as f: plistlib.dump(dict(Label=label, ProgramArguments=[PROGRAM, word, "--port", str(port)], RunAtLoad=True, ProcessType="Interactive", StandardErrorPath=log, EnvironmentVariables=dict(trial(), MAC_WATCH_TURN=label)), f)
    if ctl("bootstrap", mine(), path).returncode:
        with open(log, "ab") as f: subprocess.Popen([PROGRAM, word, "--port", str(port)], stdin=subprocess.DEVNULL, stdout=f, stderr=f, start_new_session=True, cwd=ROOT)


def turned(label):
    """The last thing such a job does is to take itself off macOS's list."""
    if label: ctl("bootout", mine(label))


def helpers():
    """Which of the two admin helpers go on writing their log while this is off, because they are from before the switch."""
    out = []
    for n in ("snitch", "santa"):
        try:
            with open(HELPER % n) as f: out += [] if "print-disabled" in f.read() else [n]
        except OSError: pass
    return out


class Notes:
    """The settings the door needs, read only."""
    def get(self, k, default=None):
        try:
            d = sqlite3.connect(f"file:{os.path.join(DATA, 'macwatch.db')}?mode=ro", uri=True, timeout=5)
            try: r = d.execute("SELECT v FROM meta WHERE k=?", (k,)).fetchone()
            finally: d.close()
            return json.loads(r[0]) if r else default
        except (sqlite3.Error, ValueError): return default
    def set(self, k, v): pass


class Shut:
    """Stands in for everything that is off."""
    def __init__(self): self.s, self.off, self.seen = Notes(), state() or dict(at=0), time.monotonic()


def door(port, stay=20):
    """Started by macOS when somebody opens the page. Leaves again when nobody asked anything for a while; macOS keeps the address."""
    from .server import Hub, serve
    lib, fds, n = ctypes.CDLL(None), ctypes.POINTER(ctypes.c_int)(), ctypes.c_size_t()
    if lib.launch_activate_socket(b"Listeners", ctypes.byref(fds), ctypes.byref(n)) or not n.value: return print("This part is started by macOS only.")
    e = Shut(); srv = serve(e, Hub(), port, sock=socket.socket(fileno=fds[0]))
    def leave():
        while time.monotonic() - e.seen < stay: time.sleep(1)
        srv.shutdown()
    threading.Thread(target=leave, daemon=True).start(); srv.serve_forever()
