"""Urgent findings on your iPhone, through a Telegram bot of your own. The message says how many there are and nothing else: no app, no site, no name.
Only one chat can ever get them: the one that opened the link with the code made here."""
import json, os, re, secrets, subprocess, threading, time, urllib.error, urllib.parse, urllib.request
from .geo import ROOT

CODE_FOR, GIVE_UP = 1800, 3600      # seconds a link works, seconds of trouble before you hear about it


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a): return None


def token(path=os.path.join(ROOT, ".env")):
    """From .env, or else from the Keychain. Without one this is simply off."""
    try:
        with open(path) as f: key = next((l.split("=", 1)[1].strip() for l in f if l.startswith("TELEGRAM_BOT_TOKEN=")), None)
    except OSError: return ""
    if key == "":
        try: key = subprocess.run(["/usr/bin/security", "find-generic-password", "-s", "mac-watch-telegram", "-w"], capture_output=True, text=True, timeout=10, stdin=subprocess.DEVNULL).stdout.strip()
        except (OSError, subprocess.TimeoutExpired): pass
    return key if re.fullmatch(r"\d{5,15}:[\w-]{30,60}", key or "") else ""


def call(key, method, **q):
    r = urllib.request.Request(f"https://api.telegram.org/bot{key}/{method}", data=urllib.parse.urlencode(q).encode(), headers={"User-Agent": "alerts/1.0"})
    with urllib.request.build_opener(NoRedirect).open(r, timeout=20) as f: return json.loads(f.read(2_000_000))["result"]


class Reach:
    def __init__(self, engine, call=call, token=token):
        self.e, self.call, self.token = engine, call, token; self.bot, self.why, self.since, self.wait, self.lock = "", "", 0, 0, threading.Lock()

    def run(self, stop):
        while not stop.wait(5): self.tick()

    def tick(self):
        now = self.e.now()
        if now < self.wait: return
        key = self.token()
        if not key: return
        try:
            chat = self.e.s.get("reach_chat")
            if not chat: self.pair(key, now)
            else: self.tell(key, chat, now)
            self.good()
        except urllib.error.HTTPError as x:
            if x.code == 429: self.wait = now + 60; return
            self.bad({401: "token", 404: "token", 403: "blocked"}.get(x.code, "refused"), now); self.wait = now + 60
        except (OSError, ValueError, KeyError, TypeError): self.bad("offline", now); self.wait = now + 30

    def good(self):
        self.why, self.since = "", 0; self.e.over("reach", "iPhone alerts", "lost", "Urgent alerts reach your iPhone again")

    def bad(self, why, now):
        self.why = why; self.since = self.since or now
        if not self.e.s.get("reach_chat") or self.e.s.q("SELECT 1 FROM findings WHERE kind='reach' AND status='open'"): return
        online = self.e.s.q("SELECT 1 FROM flows f JOIN remotes r USING(remote) WHERE f.minute>=? AND f.bin>0 AND NOT r.near LIMIT 1", now - 600)
        if why != "offline" or now - self.since > GIVE_UP and online: self.e.alert("reach", "look", "iPhone alerts", "lost", "Urgent alerts no longer reach your iPhone: " + {"token": "Telegram does not accept the bot's token any more", "blocked": "the bot was blocked or its chat deleted", "offline": "Telegram cannot be reached"}.get(why, "Telegram refused the message"))

    # ---- connecting, once ----
    def connect(self):
        """Goes on where it was switched off. The first time it gives a link that works for half an hour. Whoever opens the bot without it gets no answer."""
        key, was = self.token(), self.e.s.get("reach_paused")
        if not key: return dict(error="Put the bot's token into .env first.")
        if was: self.e.s.set("reach_paused", None); self.e.s.set("reach_from", int(self.e.now())); self.e.s.set("reach_chat", was); self.why, self.wait = "", 0; return dict(ok=True)
        try: self.bot = self.call(key, "getMe")["username"]
        except (OSError, ValueError, KeyError, TypeError): return dict(error="Telegram did not accept the token, or cannot be reached.")
        code = secrets.token_urlsafe(18); self.e.s.set("reach_code", [code, int(self.e.now())]); self.wait = 0; return dict(ok=True, link=f"https://t.me/{self.bot}?start={code}")

    def pair(self, key, now):
        code = self.e.s.get("reach_code")
        if not code or now - code[1] > CODE_FOR: return
        at = self.e.s.get("reach_at") or 0
        for u in self.call(key, "getUpdates", offset=at, limit=50, allowed_updates='["message"]'):
            at = max(at, int(u["update_id"]) + 1); m = u.get("message") or {}; chat = m.get("chat") or {}
            if code and chat.get("type") == "private" and secrets.compare_digest(str(m.get("text") or "").encode(), f"/start {code[0]}".encode()):
                code = None; self.e.s.set("reach_chat", int(chat["id"])); self.e.s.set("reach_code", None); self.e.s.set("reach_from", int(now)); self.e.s.set("reach_told", []); self.call(key, "sendMessage", chat_id=int(chat["id"]), text="Connected. You hear from Mac Watcher here only when something urgent needs you.")
        self.e.s.set("reach_at", at)

    # ---- telling ----
    def tell(self, key, chat, now):
        s = self.e.s; told = s.get("reach_told") or []; new = [f"{f['id']}|{f['ts']}" for f in s.q("SELECT id, ts FROM findings WHERE level='danger' AND status='open' AND ts>=? ORDER BY id", s.get("reach_from") or 0)]; fresh = [k for k in new if k not in told]
        if not fresh: return
        self.call(key, "sendMessage", chat_id=chat, text=f"{len(fresh)} urgent finding{'s' if len(fresh) > 1 else ''}. Open Mac Watcher to see what to do.")
        s.set("reach_told", (told + fresh)[-200:]); s.set("reach_last", int(now))

    def test(self):
        key, chat = self.token(), self.e.s.get("reach_chat")
        if not key or not chat: return dict(error="Connect your iPhone first.")
        try: self.call(key, "sendMessage", chat_id=chat, text="Test. A real one says how many urgent findings there are."); return dict(ok=True)
        except (OSError, ValueError, KeyError, TypeError): return dict(error="Telegram did not take it. Is this Mac online, and is the bot still in your chats?")

    def off(self):
        """Pauses. A bot that was blocked or refused is forgotten, so that switching on connects it anew."""
        self.e.s.set("reach_paused", None if self.why in ("blocked", "refused") else self.e.s.get("reach_chat")); self.why, self.since = "", 0
        for k in ("reach_chat", "reach_code"): self.e.s.set(k, None)
        self.e.over("reach", "iPhone alerts", "lost", ""); return dict(ok=True)

    def view(self):
        s = self.e.s; code = s.get("reach_code"); return dict(ready=bool(self.token()), on=bool(s.get("reach_chat")), waiting=bool(code and self.e.now() - code[1] <= CODE_FOR), why=self.why, last=s.get("reach_last"))
