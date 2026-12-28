"""How well is the Wi-Fi protected that this Mac is on? macOS keeps the network's name to itself, so a network is known by its router."""
import re
from .guard import out

WORDS = {0: "Open, without a password", 1: "WEP, which can be broken in minutes", 2: "The first WPA, which is outdated", 3: "WPA2", 4: "WPA3"}
ADVICE = "Others nearby can follow which sites you visit, and read whatever is not encrypted"


def rank(name):
    n = (name or "").upper()
    if n.startswith(("NONE", "OPEN")): return 0
    if n.startswith("WEP"): return 1
    if n.startswith("WPA3"): return 4
    if n.startswith(("WPA2", "OWE")): return 3
    if n.startswith("WPA"): return 2
    return None                                    # a kind this version does not know: say nothing rather than guess


def parse(text):
    """{security, router} from 'ipconfig getsummary', or None when not on Wi-Fi."""
    if not text or not re.search(r"^\s*InterfaceType : WiFi$", text, re.M) or not re.search(r"^\s*LinkStatusActive : TRUE$", text, re.M): return None
    s, r = re.search(r"^\s*Security : (\S+)", text, re.M), re.search(r"^\s*Router : ([\d.]+)$", text, re.M)
    return dict(security=s[1], router=r[1] if r else "") if s else None


def card():
    m = re.search(r"Hardware Port: Wi-Fi\nDevice: (\w+)", out("/usr/sbin/networksetup", "-listallhardwareports") or "")
    return m and m[1]


class Wifi:
    def __init__(self, engine): self.e, self.card, self.now, self.waited, self.open = engine, None, None, 0, None

    def look(self):
        self.card = self.card or card()
        w = self.card and parse(out("/usr/sbin/ipconfig", "getsummary", self.card))
        if w and w["router"]:
            m = re.search(r" at ([0-9a-f:]{11,17}) ", out("/usr/sbin/arp", "-n", w["router"]) or ""); w["id"] = m and m[1]
        return w or None

    def check(self, look=None):
        w, s = (look or self.look)(), self.e.s
        if w is None:
            self.left(); self.now, self.waited = None, 0; return
        if not w.get("id"):                        # just joined: the router answers within seconds
            self.waited += 1
            if self.waited < 4: return
            w["id"] = "router " + (w["router"] or "unknown")
        self.waited = 0
        if self.now and (self.now["id"], self.now["security"]) == (w["id"], w["security"]): return
        self.left(); self.now = w; r = rank(w["security"])
        if r is None: return
        known = s.get("wifi") or {}; best = known.get(w["id"], -1)
        where = f"the network with router {w['router']}" if w["router"] else "this network"
        if r <= 2 and best >= 3:
            self.e.alert("wifi", "danger", "Wi-Fi", w["id"] + " weaker", f"Your Wi-Fi is less protected than before: {where} used {WORDS[best]}, and now it is {WORDS[r][0].lower() + WORDS[r][1:] if r != 1 else WORDS[r]}. Someone may be imitating it")
        elif r <= 2:
            self.open = w["id"]; self.e.alert("wifi", "look", "Wi-Fi", w["id"], f"You joined Wi-Fi with weak protection. {WORDS[r]}. {ADVICE}")
        if r > best: known[w["id"]] = r; s.set("wifi", known)

    def left(self):
        if self.open: self.e.over("wifi", "Wi-Fi", self.open, "")
        self.open = None

    def view(self):
        if not self.now: return None
        r = rank(self.now["security"])
        return dict(ok=None if r is None else r >= 3, text=f"{WORDS[r]}. {ADVICE if r <= 2 else 'What you send over the air is encrypted'}" if r is not None else f"Protected by {self.now['security']}, which Mac Watcher does not know")
