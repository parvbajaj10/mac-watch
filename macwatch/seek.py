"""Programs that keep looking for sites that do not exist. Some malware tries dozens of made-up names until one of them answers its owner.
macOS notes every lookup in its log together with the program that asked. The names themselves are hidden there, so this can only count them.
Measured on a busy Mac over 17 hours and 20,000 lookups: no normal program went above 5 such names in an hour."""
import json, os, re, subprocess, threading, time
from .access import runner
from .apps import app_name, is_browser, real_path, signer

MANY, HOUR, DEAF = 20, 3600, 3 * 3600
ASKED = re.compile(r"\[R(\d+)\] DNSServiceQueryRecord START .*?qtype: A, .*?client pid: (\d+) \((.*?)\), name hash: (\w+)")
EMPTY = re.compile(r"\[R(\d+)(?:->Q\d+)?\] DNSServiceQueryRecord result .*?name hash: (\w+), type: A, rdata: <none>")
WHICH = 'process == "mDNSResponder" AND (eventMessage CONTAINS "qtype: A," OR eventMessage CONTAINS "type: A, rdata: <none>")'


class Seek:
    def __init__(self, engine, clock=time.monotonic, path=real_path):
        self.e, self.clock, self.path = engine, clock, path
        self.asked, self.lost, self.told, self.heard = {}, {}, {}, clock()

    def line(self, text):
        m = ASKED.search(text)
        if m:
            self.heard = self.clock(); self.asked[m[1]] = (int(m[2]), m[3])
            if len(self.asked) > 4000:
                for k in list(self.asked)[:2000]: del self.asked[k]
            return
        m = EMPTY.search(text)
        who = m and self.asked.get(m[1])
        if who: self.missed(*who, m[2])

    def missed(self, pid, short, name):
        now, p = self.clock(), self.lost.setdefault(short, dict(names={}, path=""))
        path = self.path(pid) or ""
        if path and os.path.basename(path).startswith(short[:12]): p["path"] = path      # a number can belong to another program by now
        p["names"][name] = now
        for k in [k for k, t in p["names"].items() if now - t > HOUR]: del p["names"][k]
        if len(p["names"]) >= MANY and now - self.told.get(short, -HOUR) >= HOUR: self.tell(short, p, now)
        if len(self.lost) > 300: self.lost = {k: v for k, v in self.lost.items() if any(now - t <= HOUR for t in v["names"].values())}

    def tell(self, short, p, now):
        recent = lambda v: sum(now - t <= HOUR for t in v["names"].values())
        if sum(recent(v) >= MANY // 2 for v in self.lost.values()) >= 3: return      # several programs at once: that is the network, not a program
        path, n = p["path"], recent(p)
        if path and is_browser(path): return      # a page may name many dead sites, and an ad blocker makes more of them
        self.told[short] = now; sort, who = signer(path) if path else ("unknown", ""); tool = bool(path) and bool(runner(path) or runner(path.lower()))
        name = os.path.basename(path) if tool else self.e.known.name(path) if path else app_name(short); bad = sort == "none"      # Python inside Xcode is still Python
        self.e.alert("seek", "danger" if bad else "look", name, "names", f"{name}{', a program without a known developer,' if bad else ', which runs scripts and commands,' if tool else ''} looked for {n} sites that do not exist within an hour. Some malware does this to find its owner" + (f". {who}" if who and not bad and not tool else ""), detail=path)

    def deaf(self):
        """True when macOS has noted no lookup at all for hours. The clock stands still while the Mac sleeps."""
        return self.clock() - self.heard > DEAF

    def run(self, stop):
        while not stop.is_set():
            proc = subprocess.Popen(["/usr/bin/log", "stream", "--style", "ndjson", "--predicate", WHICH], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, errors="replace")
            threading.Thread(target=lambda p=proc: (stop.wait(), p.terminate()), daemon=True).start(); began = self.clock()
            for l in proc.stdout:
                try: text = json.loads(l).get("eventMessage") or ""
                except ValueError: continue
                self.line(text)
            proc.wait()
            if not stop.is_set() and self.clock() - began < 30: raise RuntimeError("macOS closed its log at once")
            stop.wait(5)
