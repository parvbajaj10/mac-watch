"""Local web server. Answers only this Mac, only for its own page."""
import gzip, hashlib, hmac, io, json, os, queue, re, secrets, select, socket, subprocess, threading, time
from datetime import datetime, timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse
from . import explain, phone, stopped, tree
from .engine import REMOTE_TOOLS, expected
from .apps import about, is_browser, owner, real_path, signer
from .devices import offer_exit
from .geo import DATA, ROOT

WEB = os.path.join(ROOT, "web")
FILES = {"/": ("index.html", "text/html; charset=utf-8"), "/globe.js": ("globe.js", "text/javascript"), "/tree.js": ("tree.js", "text/javascript"),
         "/app.js": ("app.js", "text/javascript"), "/start.js": ("start.js", "text/javascript"), "/last.js": ("last.js", "text/javascript"), "/sw.js": ("sw.js", "text/javascript"),
         "/style.css": ("style.css", "text/css"),
         "/land.bin": ("land.bin", "application/octet-stream"),
         "/land.txt": ("land.txt", "text/plain"), "/app.webmanifest": ("app.webmanifest", "application/manifest+json"),
         "/favicon.ico": ("icon-192.png", "image/png"),          # Safari asks for this one when it has forgotten the page's own
         **{f"/icon-{n}.png": (f"icon-{n}.png", "image/png") for n in (180, 192, 512)},
         **{f"/splash-{d}-{o}.jpg": (f"splash-{d}-{o}.jpg", "image/jpeg") for d in ("iphone", "ipad", "ipad3") for o in "pl"}}      # nothing else in the folder can be fetched
CSP = "default-src 'none'; script-src 'self'; worker-src 'self'; style-src 'self' 'unsafe-inline'; connect-src 'self'; manifest-src 'self'; img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"


class Hub:
    def __init__(self):
        self.clients, self.lock = set(), threading.Lock()

    def publish(self, msg):
        data = json.dumps(msg, separators=(",", ":"))
        with self.lock:
            for q in list(self.clients):
                try:
                    q.put_nowait(data)
                except queue.Full:                 # frozen for minutes: end its connection, so it connects again when it wakes up
                    q.left = True; self.clients.discard(q)


def midnight():
    return int(datetime.now().replace(hour=0, minute=0, second=0, microsecond=0).timestamp())


def wall():
    """The firewall that can block here: Little Snitch, or LuLu, which is free. Empty when there is none."""
    return next((n for n in ("Little Snitch", "LuLu") if os.path.exists(f"/Applications/{n}.app")), "")


def deny(app, what, snitch):
    """One sentence on how to block it, in the words of the firewall that is here."""
    w = wall()
    return snitch if w == "Little Snitch" else f"In LuLu, add a rule for {app} that blocks {what}." if w else f"A firewall can block {what}. LuLu is free: see Settings, Block automatically."


def todo(f):
    app = f["app"]
    if f["kind"] == "malware-phone" and (app == "App not known" or app.endswith(", probably")):
        return ["Close the apps and tabs you have open on that device. Which of them it was is not certain, because only the site was seen, not the app.", "Installed something new lately? Delete it.", "If you typed a password there, change it from another device."]
    if f["kind"] == "malware-phone":
        return [f"Close {app} on that device. If it is a browser, close the tab and do not open anything it downloaded.", f"Not an app you know? Delete it from that device.", "If you typed a password there, change it from another device."]
    if f["kind"] == "patch" and f["level"] == "danger":
        return [f"Do not run anything from {app} until it is gone.", f"Remove {f['value']}, or press Update in the Updates tab if a clean version is offered.", "It may have read your passwords and keys. Change the important ones from another device."]
    if f["kind"] == "patch":
        return ["Open the Updates tab and press Update next to it.", "Need the old version for something? Then mark it as expected."]
    if f["kind"] == "expiry" and f["value"] == "certificate":
        return ["Open Tailscale on this Mac and check that it is on. It renews the address by itself when it can reach the internet.", "Still there tomorrow? Run ./mac-watch phone https in the Mac Watcher folder. It asks for a new one."]
    if f["kind"] == "expiry":
        return ["Once and for good: open login.tailscale.com, Machines, press the three dots next to this device and choose Disable key expiry.", "Or sign in to Tailscale again on that device before the day comes. That helps for six months.", "Do you not use the page there? Then mark it as expected."]
    if f["kind"] == "backup":
        return ["Connect an external disk and choose it in System Settings, General, Time Machine.", "A disk about twice the size of what you want to keep is enough.", "Do you back up another way? Then mark it as expected and it stays quiet."]
    if f["kind"] == "upload":
        return [f"Did you just send, back up or sync something with {app}? Then mark it as expected.", f"Not you? Quit {app}, and look under Apps where the data went.", deny(app, "the app until you know", "If you cannot explain it, deny the app in Little Snitch until you know.")]
    if f["kind"] == "simulator":
        return ["Did you, Xcode or Claude start a simulator? Then mark it as expected, and new programs in it stay quiet.", "Not you? Quit Simulator, and look in Review for what else ran at that time. A malware site is still reported, also from a simulator."]
    if f["kind"] == "tester":
        return ["Is Claude or a script of yours testing a web page? Then this is normal. Mark it as expected and it stays quiet.", "Nobody is testing anything? Look at what runs in Claude and in your Terminal.", "If it opens the saved passwords or cookies of one of your browsers, that is still an urgent alert."]
    if f["kind"] == "seek":
        return [f"Is {app} a network or security tool, or a script you ran? Then mark it as expected.", f"Not you? Quit {app}, and look at where it is stored before deleting it. The place is under Details.", "macOS hides which names were tried, so they cannot be shown here."]
    if f["kind"] == "keys":
        return ["Is it for shortcuts, typing help or remote control, and did you install it? Then mark it as expected.", f"Not you? Quit {app} and remove it under Input Monitoring and Accessibility in System Settings, Privacy & Security.", "Then change the passwords you typed since it appeared, from another device."]
    if f["kind"] == "malware":
        return [f"Quit {app} now. If it will not quit, use Force Quit or turn off Wi-Fi.",
                f"Not something you installed? Move {app} to the Bin and check System Settings, General, Login Items for anything you do not know.",
                f"Something you trust, like a browser? Then a website caused it: close that tab, and do not open anything it downloaded.",
                deny(app, "this address", "In Little Snitch, add a rule that denies this address for any app."),
                "If you typed a password into it, change that password from another device."]
    if f["kind"] == "remote" and app.split(" (")[0] in REMOTE_TOOLS:
        return ["Is this you, from another device? Then mark it as expected.", f"Not you? Quit {app} now. That ends the session.", f"Then change the password for {app} and for this Mac, or remove {app}."]
    if f["kind"] == "blind":
        fix = {"Little Snitch's log": "In Little Snitch, open Settings, Security and check that Allow access via Terminal is on.", "Micro Snitch": "Open Micro Snitch again.", "The Santa link": "Open System Settings, General, Login Items & Extensions and check that Santa is allowed. If Santa was updated lately, Mac Watcher may need an update too."}
        return ["Did you quit or change something just now? Start it again and this closes by itself.", fix.get(f["value"], "Quit Mac Watcher and start it again."), "Not you? Restart the Mac. Malware sometimes switches off what could see it."]
    if f["kind"] == "door":
        return ["Did you start a server, share something or install this on purpose? Then mark it as expected.", f"Not on purpose? Quit {app}. That closes the door.", "Turn on the firewall in System Settings, Network, so that new programs have to ask first."]
    if f["kind"] == "power":
        return ["Did you just allow this, or does it fit what the extension is for? Then mark it as expected.", "Not sure? Turn it off in the browser's extension settings until you know. Extensions are sometimes sold, and the new owner adds more.", "If it could read your sign-in cookies and you do not trust it, remove it, then sign out of important sites and in again."]
    if f["kind"] == "wifi" and f["level"] == "danger":
        return ["Leave this network now and use your iPhone's hotspot.", "At home? Check the router's Wi-Fi security in its settings. It should be WPA2 or WPA3.", "Changed it yourself? Then mark it as expected."]
    if f["kind"] == "wifi":
        return ["Your iPhone's hotspot is the safer choice, above all for banking or work.", "Staying? Use only sites with https, and turn on a VPN if you have one.", "Never continue past a certificate warning on this network."]
    if f["kind"] == "protection":
        return ["Did you turn this off yourself? Turn it back on when you are done.", "Not you? Turn it on again now in System Settings, Privacy & Security or Network.", "Then look at Review and Apps for anything new around the same time."]
    if f["kind"] == "trust":
        return ["Did you just install or set this up? Then mark it as expected.", {"Trusted certificate": "Not you? Delete it in Keychain Access. Whoever made it could read your encrypted traffic.",
                "Browser extension": "Not you? Remove it in that browser's extension settings. Extensions can read the pages you open."}.get(f["value"], "Not you? Look for it in System Settings and remove it.")]
    if f["kind"] == "program":
        return ["Did you download or build it on purpose? Then mark it as expected.", f"Not you? Quit it, then delete {f['value']}.", "Changed a password while it was running? Change it again from another device."]
    if f["kind"] == "tool":
        return ["Is it a script or program you ran or built yourself? Then mark it as expected.", f"Not you? Quit it, and look at {f['value']} before deleting it."]
    if f["kind"] == "maker":
        return [f"Did you just install or build this version of {app} yourself? Then mark it as expected.", f"Not you? Quit {app}, delete it, and download it again from its own website.", "Apps are sometimes sold to another company. A quick search for the name tells you."]
    if f["kind"] == "beat":
        return ["Is it something you run or built yourself, like a monitor or sync script? Then mark it as expected.", *([f"Not you? Quit {app} and deny {f['value']} in Little Snitch."] if wall() == "Little Snitch" else [f"Not you? Quit {app}.", deny(app, f["value"], "")]), "Then find what starts it in System Settings, General, Login Items & Extensions."]
    if f["kind"] == "router":
        return ["Did you restart or replace your router just now? Then mark it as expected.", "On public Wi-Fi? Leave that network. Someone may be passing your traffic through their own device.", "At home and nothing changed? Restart the router, and change its password."]
    if f["kind"] == "device":
        return ["Were you on a call or recording? Then mark it as expected.", "Not you? Look at the Access tab for apps allowed to use it, and remove any you do not know."]
    if f["kind"] == "incoming":
        return [f"Do you share something through {app} on purpose? Then mark it as expected.", f"Not on purpose? Quit {app}, and turn on the firewall in System Settings, Network."]
    if f["kind"] == "remote":
        return ["Is this you, from another device? Then mark it as expected.",
                f"Not you? Turn off {app} in System Settings, General, Sharing. That disconnects them.", "Then change this Mac's password."]
    if f["kind"] == "startup":
        return [f"Did you just install or update {app}? Then mark it as expected.",
                "Not you? Turn it off in System Settings, General, Login Items & Extensions.", "Then find the program shown under Details, and delete it if you do not recognise it."]
    if f["kind"] == "permission":
        return ["Did you just allow this? Then mark it as expected.", "Not you? Remove it in System Settings, Privacy & Security, then find out what the app is."]
    if f["kind"] == "combo" and f["level"] == "danger":
        return [f"Did you build {app} or get it from a place you trust? Then mark it as expected.", f"Not you? Quit {app}, turn it off in System Settings, General, Login Items & Extensions, and take away its permissions in Privacy & Security.", "Delete it, then change the passwords you typed since it appeared, from another device.", "Details lists everything it did."]
    if f["kind"] == "combo":
        return [f"Did you just install or update {app}? Then mark it as expected.", f"Not you? Quit {app}, delete it, and look for it in Login Items & Extensions and Privacy & Security in System Settings.", "Details lists everything it did."]
    if f["kind"] == "way":
        return {"SSH key": ["Did you or a tool you use just add this key? Then mark it as expected.", "Not you? Turn off Remote Login in System Settings, General, Sharing. Then open ~/.ssh/authorized_keys and delete the line shown under Details.", "Change your Mac's password, and look at Review and Access for anything new around the same time."],
                "Hosts file": ["Did you or a developer tool add this? Then mark it as expected.", "Not you? Open /etc/hosts and remove the lines shown under Details. They can send a website's name to somebody else's computer."]}.get(app, ["Did you change this, or did you just install a tool that needs it? Then mark it as expected.", "Not you? Look at what is shown under Details, undo it, and change your Mac's password."])
    if f["kind"] == "secrets" and f["level"] == "danger":
        return [f"Did you just run {app} yourself, or a script that backs up or moves a browser? Then mark it as expected.", "Not you? Turn off Wi-Fi first: whatever was copied may not have been sent yet.", "Look under Apps and Review for what started it, and delete that.", "From another device: change the passwords saved in that browser, and sign out everywhere on your most important accounts. That makes stolen cookies worthless."]
    if f["kind"] == "secrets":
        return [f"Did you just import bookmarks or passwords into {app}, or is it a password manager or backup? Then mark it as expected.", f"Not you? Quit {app} and delete it, then change the passwords saved in that browser from another device."]
    if f["kind"] == "reach":
        return ["In Telegram, check that the chat with your bot is still there and not blocked.", "Made a new token? Put it into .env as TELEGRAM_BOT_TOKEN.", "Then connect again under Settings, and send a test."]
    if f["kind"] == "lost":
        return ["Did you remove the profile or Santa on purpose? Then mark it as expected.", "Not you? Run sudo ./admin/secrets.sh in the Mac Watcher folder again, and look for anything new around that time.", "Malware sometimes switches off what could see it."]
    if f["kind"] == "breach":
        return (["Do you have an account there? Change its password. Type the address yourself, and do not use a link from an email.", "Used the same password anywhere else? Change it there too. That is how most accounts are taken over.", "Turn on two-step sign-in or a passkey for it.", "No account there? Then nothing of yours leaked, and you can mark it as expected."] if "Passwords leaked" in f["why"]
                else ["Your password is not affected.", "Do you have an account there? Expect emails and messages that know your name or address, and do not follow links in them.", "No account there? Then mark it as expected."])
    if f["kind"] == "repair":
        return ["Nothing to do: Mac Watcher repaired itself and runs normally.", "Happens again? The disk may be failing. Run First Aid in Disk Utility and make a backup."]
    if f["kind"] == "new-app":
        return ["Did you just install or run it? Then mark it as expected.", "Not you? Quit it, and look at where it is stored before deleting it."]
    if f["kind"] == "suspect":
        return ["This list is not certain, so there is no need to panic.", *([f"If you do not know why {app} would contact this address, deny it in Little Snitch."] if wall() == "Little Snitch" else [f"If you do not know why {app} would contact this address, quit it.", deny(app, "this address", "")])]
    return [f"Does it make sense for {app}? Then mark it as expected and it stays quiet.", *(["If not, deny it in Little Snitch. You can always undo that."] if wall() == "Little Snitch" else [f"If not, quit {app}.", deny(app, "this address", "")])]


def health(e, now):
    """What Mac watch cannot see right now. A quiet page must never look like a safe one."""
    out = []
    if now - e.began < 120: return out
    out += e.check.lines()
    if now - getattr(e, "alerts_at", 0) > 120: out.append("The Mac Watch helper is not running, so alerts cannot appear")
    old = [f["name"] for f in e.feeds.status if f["sure"] and now - (f["updated"] or 0) > 3 * 86400]
    if getattr(e, "access", None) and e.access.permissions is None: out.append("New app permissions go unseen. Turn on Mac Watch in System Settings, Privacy & Security, Full Disk Access")
    if e.knock_fails >= 3: out.append("KnockKnock's daily scan keeps failing, so rare kinds of startup items go unseen. Open KnockKnock once to see why")
    if getattr(e, "updates", None) and e.updates.late(): out.append("Updates and security holes have not been checked for three weeks. The reason is in the Updates tab")
    if old: out.append(f"Malware list out of date: {', '.join(old)}")
    dead = [f["name"] for f in e.feeds.status if f["sure"] and f.get("stale") and not f.get("sleeps") and f["name"] not in old]      # it still downloads, but nobody adds to it any more
    if getattr(e, "breaches", None) and now - e.began > 7200 and now - e.breaches.at > 7 * 86400: out.append("The list of data breaches has not been updated for a week, so new ones go unseen")
    if getattr(e, "live", None) and e.live.blocked: out.append("Tailscale's record of your iPhone's and iPad's traffic cannot be read, so they are only seen by cable or on this Wi-Fi. An update of Tailscale or of Mac Watcher may help")
    if getattr(e, "seek", None) and e.seek.deaf(): out.append("macOS has noted no site lookups for hours, so a program that tries many made-up sites goes unseen")
    if getattr(e, "agents", None) and e.agents.deaf(): out.append("Claude Code is in use, but its record can no longer be read, so what it does goes unseen. An update of Mac Watcher may help")
    if getattr(e, "lastview", None) and e.lastview.late(): out.append(e.lastview.late())
    if dead: out.append(f"Malware list no longer updated by its maker: {', '.join(dead)}")
    return out


def edition():
    """Changes whenever a file of the page changes, so an app left open on a phone knows it is out of date."""
    return max(int(os.stat(os.path.join(WEB, f)).st_mtime) for f, _ in FILES.values())


def blocked(s, a, z, most=8):
    """What the firewall stopped, one line for each app and site, straight from the traffic. A site on a malware list already has its own red line."""
    out = {}
    for r in s.q("""SELECT f.app, CASE WHEN f.host='' THEN f.remote ELSE f.host END site, SUM(f.n) n, MAX(f.minute) ts
        FROM stops f WHERE f.minute>=? AND f.minute<? AND NOT EXISTS(SELECT 1 FROM marks m WHERE m.app=f.app AND m.remote=f.remote) GROUP BY 1, 2""", a, z):
        app = "Little Snitch" if r["app"].startswith("at.obdev.littlesnitch") else r["app"]; x = out.setdefault((app, r["site"]), dict(ts=0, kind="blocked", n=0)); x["ts"] = max(x["ts"], r["ts"]); x["n"] += r["n"]
        x["text"] = f"{app} was blocked from {r['site']}" + (f" ({x['n']} times)" if x["n"] > 1 else "")
    return [dict(ts=x["ts"], kind=x["kind"], text=x["text"]) for x in sorted(out.values(), key=lambda x: -x["ts"])[:most]]


def log(s, n=0, a=0, z=1 << 40):
    """The newest events in plain words, repeats folded into one line. a and z: only between these times.
    Without n: for the list on the globe page, which folds 80 events at a time so that older lines stay in place."""
    rows, at = [], {}
    paths = {r["app"]: r["path"] or "" for r in s.q("SELECT app, path FROM apps")}
    for i, r in enumerate(s.q("SELECT ts, kind, text FROM events WHERE ts>=? AND ts<? ORDER BY id DESC LIMIT ?", a, z, 2000 if n else 480)):
        app, uses, org = r["text"].partition(" uses ") if r["kind"] == "learn" else (r["text"], "", "")
        key = (0 if n else i // 80, r["kind"], app); old = at.get(key)
        if old:
            old["n"] += 1
            if org and org not in old["orgs"]: old["orgs"].append(org)
        else: at[key] = dict(ts=r["ts"], kind=r["kind"], app=app, n=1, orgs=[org] if org else []); rows.append(at[key])
    out = []
    for r in rows[:n or 60]:
        text = r["app"]
        if r["orgs"]:
            what = "iPhone simulator" if "/CoreSimulator/" in paths.get(text, "") else about(text, paths.get(text, ""))
            text += (f" ({what})" if what else "") + f" uses {r['orgs'][0]}" + (f" and {len(r['orgs']) - 1} more" if len(r["orgs"]) > 1 else "")
        elif r["n"] > 1: text += f" ({r['n']} times)"
        out.append(dict(ts=r["ts"], kind=r["kind"], text=text))
    halted = blocked(s, a or int(time.time()) - 86400, z)
    return sorted(out + halted, key=lambda r: -r["ts"])[:n or 60] if halted else out


def days(s):
    """Every day that is still kept, newest first."""
    oldest, newest = s.slow("SELECT MIN(minute) a, MAX(minute) z FROM flows")[0].values()
    if oldest is None: return []
    have, out, today, d = {r["at"]: r for r in s.q("SELECT * FROM day_totals")}, [], midnight(), datetime.fromtimestamp(oldest).replace(hour=0, minute=0, second=0, microsecond=0)
    while (a := int(d.timestamp())) <= max(today, newest):
        z = int((d + timedelta(days=1)).timestamp()); r = have.get(a)      # a day that is over never changes, so it is added up once
        if not r:
            r = dict(at=a, **s.slow("SELECT COALESCE(SUM(bout),0) o, COALESCE(SUM(bin),0) i, COUNT(DISTINCT app) apps FROM flows WHERE minute>=? AND minute<?", a, z)[0])
            if a < today: s.x("INSERT OR REPLACE INTO day_totals VALUES(?,?,?,?)", a, r["o"], r["i"], r["apps"])
        if r["apps"]: out.append(dict(r, **s.q("SELECT COUNT(*) n, COALESCE(SUM(level='danger'),0) bad FROM findings WHERE ts>=? AND ts<?", a, z)[0]))
        d += timedelta(days=1)
    return out[::-1]


def recap(s, now=None):
    """The last 7 days in a few lines of (title, text). Only what is new, large or was flagged."""
    now = int(now or time.time()); a, out = now - 7 * 86400, []
    def names(rows, most=6): return ", ".join(rows[:most]) + (f" and {len(rows) - most} more" if len(rows) > most else "")
    def size(n):
        for u in ("bytes", "KB", "MB", "GB"):
            if n < 1000 or u == "GB": return f"{n:.0f} {u}" if n >= 10 or u == "bytes" else f"{n:.1f} {u}"
            n /= 1000
    oldest = s.q("SELECT MIN(minute) a FROM flows")[0]["a"]
    if oldest is None: return out
    tot = lambda x, z: s.q("SELECT COALESCE(SUM(bout),0) o, COALESCE(SUM(bin),0) i FROM flows WHERE minute>=? AND minute<?", x, z)[0]
    t, was = tot(a, now + 60), tot(a - 7 * 86400, a); more = ""
    if oldest <= a - 7 * 86400 and was["o"] > 1e6:
        r = t["o"] / was["o"]; more = f". That is {r:.1f} times the week before" if r >= 1.5 else ". That is much less than the week before" if r <= .5 else ". About the same as the week before"
    out.append(("Sent and received", f"{size(t['o'])} sent, {size(t['i'])} received{more}"))
    top = s.q("SELECT app, SUM(bout) o FROM flows WHERE minute>=? GROUP BY +app ORDER BY o DESC LIMIT 3", a)
    out.append(("Sent the most", ", ".join(f"{r['app']} ({size(r['o'])})" for r in top)))
    if oldest <= a - 86400:           # else everything would be new
        apps = [r["app"] for r in s.q("SELECT f.app, a.path, SUM(bout+bin) n FROM flows f LEFT JOIN apps a USING(app) GROUP BY f.app HAVING MIN(minute)>=? ORDER BY n DESC", a) if not (r["path"] or "").startswith(("/System/", "/usr/", "/Library/Apple/"))]          # macOS's own parts are not news
        out.append(("New apps online", names(apps) or "None"))
        lands = [r["cc"] for r in s.q("SELECT r.cc FROM flows f JOIN remotes r USING(remote) WHERE NOT r.near AND r.cc<>'' GROUP BY r.cc HAVING MIN(f.minute)>=? ORDER BY SUM(f.bout) DESC", a)]
        out.append(("New countries", lands))
    f = s.q("SELECT status, level, COUNT(*) n FROM findings WHERE ts>=? GROUP BY 1, 2", a); n = sum(r["n"] for r in f); bad = sum(r["n"] for r in f if r["level"] == "danger"); wait = sum(r["n"] for r in f if r["status"] == "open")
    out.append(("Findings", f"{n}, {f'{bad} of them urgent' if bad else 'none of them urgent'}. {f'{wait} still in Review' if wait else 'All dealt with'}" if n else "None"))
    return out


def day_end(a): return int((datetime.fromtimestamp(a).replace(hour=0, minute=0, second=0, microsecond=0) + timedelta(days=1)).timestamp())          # a day with a clock change has 23 or 25 hours


def one_day(e, a):
    s, z = e.s, day_end(a)
    used = s.q("SELECT kind, app, detail, COUNT(*) n, MIN(start) first FROM uses WHERE start<? AND (end>=? OR end IS NULL AND start>=?) GROUP BY 1, 2, 3 ORDER BY kind='remote' DESC, n DESC LIMIT 20", z, a, a)
    return dict(apps=s.q("SELECT app, SUM(bout) o, SUM(bin) i FROM flows WHERE minute>=? AND minute<? GROUP BY +app ORDER BY o+i DESC LIMIT 12", a, z),
                where=s.q("SELECT CASE WHEN r.near THEN '~near' ELSE r.cc END cc, SUM(f.bout) o, SUM(f.bin) i FROM flows f JOIN remotes r USING(remote) WHERE f.minute>=? AND f.minute<? AND (r.near OR r.cc<>'') GROUP BY 1 ORDER BY o+i DESC LIMIT 12", a, z),
                found=s.q("SELECT ts, level, why FROM findings WHERE ts>=? AND ts<? ORDER BY level='danger' DESC, ts LIMIT 30", a, z), used=used, log=log(s, 40, a, z))


def search(s, q):
    """Which app contacted this site or company, on this Mac and on the phone and iPad. The answer never leaves this Mac."""
    q = q.strip()[:80]
    if len(q) < 2: return []
    like = "%" + re.sub(r"([\\%_])", r"\\\1", q) + "%"
    mac = s.q(r"""SELECT h.app, h.host site, r.org, CASE WHEN r.near THEN '~near' ELSE r.cc END cc, MAX(h.last) last, 'Mac' device, MAX(EXISTS(SELECT 1 FROM marks m WHERE m.app=h.app AND m.remote=h.remote AND m.host IN ('', h.host))) bad
        FROM hosts h JOIN remotes r USING(remote) WHERE h.host LIKE ? ESCAPE '\' OR h.app LIKE ? ESCAPE '\' OR r.org LIKE ? ESCAPE '\' GROUP BY h.app, h.host ORDER BY last DESC LIMIT 60""", like, like, like)
    more = s.q(r"""SELECT f.app, r.ip site, r.org, CASE WHEN r.near THEN '~near' ELSE r.cc END cc, MAX(f.minute) last, 'Mac' device, MAX(EXISTS(SELECT 1 FROM marks m WHERE m.app=f.app AND m.remote=f.remote)) bad
        FROM flows f JOIN remotes r USING(remote) WHERE (r.org LIKE ? ESCAPE '\' OR r.ip LIKE ? ESCAPE '\') AND NOT EXISTS(SELECT 1 FROM hosts h WHERE h.app=f.app AND h.remote=f.remote) GROUP BY f.app, r.org ORDER BY last DESC LIMIT 30""", like, like)
    away = s.q(r"""SELECT f.app, COALESCE(NULLIF(f.host,''), f.remote) site, COALESCE(r.org,'') org, COALESCE(r.cc,'') cc, MAX(f.last) last, f.device, 0 bad FROM phone_flow f LEFT JOIN remotes r USING(remote)
        WHERE f.host LIKE ? ESCAPE '\' OR f.app LIKE ? ESCAPE '\' OR r.org LIKE ? ESCAPE '\' GROUP BY f.device, f.app, 2 ORDER BY last DESC LIMIT 30""", like, like, like)
    asked = s.q(r"""SELECT '' app, host site, '' org, '' cc, MAX(last) last, device, 0 bad FROM phone_dns WHERE host LIKE ? ESCAPE '\' GROUP BY device, host ORDER BY last DESC LIMIT 30""", like)
    seen = {(r["device"], r["site"]) for r in away}; away += [dict(r, app="Looked up") for r in asked if (r["device"], r["site"]) not in seen]      # by name only, so the app is not known
    return sorted(mac + more + away, key=lambda r: -r["last"])[:80]


def alerted(e):
    """Apps with an open alert, for the globe and the tree: which app, how many alerts, and the sites they are about. An alert without a site marks only the app."""
    s, out = e.s, {}
    def add(app, why, n=1):
        x = out.setdefault(app, dict(app=app, n=0, why=why, sites=[])); x["n"] += n; return x["sites"]
    def site(to, remote, host=""):
        r = (s.q("SELECT ip, host, lat, lon, city, cc, org, near FROM remotes WHERE remote=?", remote) or [None])[0]
        if r and len(to) < 12 and not any(x["ip"] == r["ip"] and x["host"] == (host or r["host"] or "") for x in to): to.append(dict(ip=r["ip"] or "", host=(host or r["host"] or "").lower(), city=(r["city"] or "").split(" (")[0], cc=r["cc"] or "", org=r["org"] or "", lat=None if r["near"] else r["lat"], lon=r["lon"]))
    for f in s.q("SELECT f.app, f.why, f.remote, f.kind, f.value FROM findings f JOIN apps a ON a.app=f.app WHERE f.status='open' ORDER BY f.level='danger' DESC, f.last DESC LIMIT 60"):
        to = add(f["app"], f["why"])
        if f["remote"]: site(to, f["remote"], f["value"] if f["kind"] == "malware" and "." in f["value"] and not re.fullmatch(r"[\d.:a-f]+", f["value"]) else "")
    g = getattr(e, "agents", None); new = g.fresh() if g else []
    if new:
        to = add("claude", new[0]["what"], len(new))
        for n in g.reached(new): site(to, n["remote"], n["host"])
    return sorted(out.values(), key=lambda x: -x["n"])


def halted(s, since):
    """The apps with a red light: something they tried was blocked, or they reached for a known malware site."""
    out = {r["app"]: dict(app=r["app"], d=r["d"], bad=0) for r in s.q("SELECT app, SUM(denied) d FROM flows WHERE minute>=? AND denied>0 GROUP BY +app ORDER BY MAX(minute) DESC, d DESC LIMIT 60", since)}
    for r in s.q("SELECT app, COUNT(*) n FROM marks WHERE last>=? GROUP BY app", since): out.setdefault(r["app"], dict(app=r["app"], d=0, bad=0))["bad"] = r["n"]
    return sorted(out.values(), key=lambda x: -x["bad"])[:60]


def today(e, day):
    """The sums of today. They read the whole day, so everybody who asks within three seconds shares one answer: a page asks every four, and there may be several."""
    s = e.s; at, was, got = getattr(e, "sums", (0, 0, None))
    if got and was == day and 0 <= time.monotonic() - at < 3: return got
    tot = s.q("SELECT COALESCE(SUM(bout),0) o, COALESCE(SUM(bin),0) i, COALESCE(SUM(conns),0) c, COALESCE(SUM(denied),0) d, (SELECT COUNT(DISTINCT remote) FROM flows JOIN remotes r USING(remote) WHERE minute>=? AND COALESCE(r.ip, '')<>'') r FROM flows WHERE minute>=?", day, day)[0]      # iCloud hides some addresses
    where = s.q("""SELECT CASE WHEN r.near THEN '~near' ELSE r.cc END cc, SUM(f.bout) o, SUM(f.bin) i, SUM(f.denied) d, MAX(EXISTS(SELECT 1 FROM marks m WHERE m.app=f.app AND m.remote=f.remote)) bad
        FROM flows f JOIN remotes r USING(remote) WHERE f.minute>=? AND (r.near OR r.cc<>'') GROUP BY 1 ORDER BY o DESC LIMIT 8""", day)
    bins = s.q("SELECT (minute-?)/600 b, SUM(bout) o, SUM(bin) i, SUM(denied) d FROM flows WHERE minute>=? GROUP BY b", day, day)
    e.sums = (time.monotonic(), day, (tot, where, bins)); return tot, where, bins


def state(e):
    # +app: without the plus SQLite walks through the whole history in the order of the apps instead of reading the last minutes
    s, day, now = e.s, midnight(), int(time.time()); tot, where, bins = today(e, day)
    recent = s.q("SELECT app, SUM(bout) o, SUM(bin) i, SUM(conns) c, SUM(denied) d FROM flows WHERE minute>=? GROUP BY +app ORDER BY o+i DESC LIMIT 66", now - 900); recent, others = recent[:6], [dict(app=r["app"], o=r["o"], i=r["i"]) for r in recent[6:]]      # everybody gets a light, the busiest six also a line
    marks = s.q("SELECT (ts-?)/600 b, MAX(level='danger') bad, COUNT(*) n FROM findings WHERE ts>=? GROUP BY b", day, day)
    return dict(edition=edition(), now=now, day=day, started=min(s.get("started") or now, s.q("SELECT MIN(minute) a FROM flows")[0]["a"] or now), learn_until=s.get("learn_until"), home=e.home, totals=tot, where=where,
                active=s.q("SELECT r.cc, MAX(EXISTS(SELECT 1 FROM marks m WHERE m.app=f.app AND m.remote=f.remote) OR f.denied>0) bad FROM flows f JOIN remotes r USING(remote) WHERE f.minute>=? AND NOT r.near AND r.cc<>'' GROUP BY r.cc", now - 1800),
                recent=recent, others=others, bins=bins, marks=marks, stopped=halted(s, now - 900),
                open=s.q("SELECT COUNT(*) n, COALESCE(SUM(level='danger'),0) bad FROM findings WHERE status='open'")[0],
                log=log(s),
                using=s.q("SELECT kind, app, detail FROM uses WHERE end IS NULL AND kind<>'location' ORDER BY kind='remote' DESC, start DESC LIMIT 4"),
                amber=alerted(e), flags=len(e.agents.fresh()) if getattr(e, "agents", None) else 0, alerts=getattr(e, "alerts", None), health=health(e, now), devices=e.devices.view(),
                live=now - e.last.get("sample", 0) < 15, snitch=now - e.snitch_at < 60)


def api(e, path, qs):
    s = e.s
    if path == "/api/state":
        return state(e)
    if path == "/api/findings":
        out = s.q("""SELECT f.*, r.city, r.cc, r.org, r.ip, r.near, a.path,
            COALESCE((SELECT host FROM parts p WHERE p.app=f.app AND p.remote=f.remote AND p.slot BETWEEN f.ts-1800 AND f.ts AND p.first<=f.ts+5 AND host<>'' ORDER BY p.first DESC LIMIT 1),
            (SELECT host FROM hosts h WHERE h.app=f.app AND h.remote=f.remote ORDER BY last DESC LIMIT 1)) host FROM findings f LEFT JOIN remotes r USING(remote) LEFT JOIN apps a ON a.app=f.app
            ORDER BY f.status='open' DESC, f.level='danger' DESC, f.last DESC LIMIT 2000""")
        for f in out:
            if f["status"] == "open":
                f["signer"] = signer(f["path"])[1] if f["path"] and f["kind"] not in ("new-app", "startup") else ""
                f["todo"] = next((p[4] for p in getattr(getattr(e, "lookups", None), "trouble", ()) if p[0] == f["value"]), ["This closes by itself when it works again."]) if f["kind"] == "sitelog" else todo(f); f["expected"] = expected(f["kind"], f["value"])
        who = e.agents.blamed([f["id"] for f in out if f["status"] == "open"]) if getattr(e, "agents", None) else {}
        for f in out: f["agent"] = who.get(f["id"])
        return out
    if path == "/api/flags":
        if not getattr(e, "agents", None): return None
        d = (qs.get("days") or ["7"])[0]; return e.agents.short() if qs.get("new") else e.agents.view(min(int(d), 90) if d.isdigit() else 7)
    if path == "/api/apps":
        week = int(time.time()) - 7 * 86400
        apps = s.q("""SELECT f.app, a.path, a.first, SUM(f.bout) o, SUM(f.bin) i, SUM(f.conns) c, SUM(f.denied) d, MAX(f.minute) last
            FROM flows f LEFT JOIN apps a USING(app) WHERE f.minute>=? GROUP BY f.app ORDER BY o DESC, i DESC""", week); at = {}
        for r in s.slow("""SELECT f.app, r.org, r.near, CASE WHEN r.near THEN '' ELSE r.cc END cc, SUM(f.bout) o, SUM(f.bin) i FROM flows f JOIN remotes r USING(remote)
                WHERE f.minute>=? GROUP BY 1,2,3,4 ORDER BY o DESC, i DESC""", week): at.setdefault(r.pop("app"), []).append(r)
        for a in apps:
            a["places"] = at.get(a["app"], [])[:12]; a["more"] = len(at.get(a["app"], [])) - len(a["places"])
            a["about"] = about(a["app"], a["path"])
        return apps
    if path == "/api/device":
        d = (qs.get("name") or [""])[0]
        if d not in names(e): return None
        after = (qs.get("after") or [""])[0]
        return dict(e.live.view(d, int(after) if after.isdigit() else None), report=phone.view(e, d) if qs.get("report") else None, now=int(time.time()), dns=e.lookups.view(d, bool(qs.get("report"))) if getattr(e, "lookups", None) else None)
    if path == "/api/blocked": return stopped.board(e, wall())
    if path == "/api/last": return e.lastview.newest() if getattr(e, "lastview", None) else None
    if path == "/api/lastview": return e.lastview.view() if getattr(e, "lastview", None) else None
    if path == "/api/reach": return e.reach.view() if getattr(e, "reach", None) else dict(ready=False, on=False, waiting=False, why="", last=None)
    if path == "/api/tree":
        n = (qs.get("days") or ["0"])[0]; return tree.view(e, (qs.get("app") or [None])[0], min(int(n), 90) if n.isdigit() else 0, (qs.get("pick") or [])[:tree.STEP])
    if path == "/api/sites":
        n = (qs.get("days") or ["0"])[0]; return tree.sites(e, (qs.get("app") or [""])[0], tree.midnight(min(int(n), 90) if n.isdigit() else 0))[:2000]
    if path == "/api/app":
        return tree.about_app(e, (qs.get("name") or [""])[0])
    if path == "/api/away":
        return e.away.view()
    if path == "/api/days":
        return days(s)
    if path == "/api/week":
        return recap(s)
    if path == "/api/day":
        a = (qs.get("at") or [""])[0]
        return one_day(e, int(a)) if re.fullmatch(r"[0-9]{1,11}", a) else None
    if path == "/api/search":
        return search(s, (qs.get("q") or [""])[0])
    if path == "/api/ports":
        try: return e.ports.view() if getattr(e, "ports", None) else None
        except (OSError, subprocess.SubprocessError): return dict(ports=None)
    if path == "/api/access":
        return e.access.view()
    if path == "/api/explain":
        w = subject(e, (qs.get("app") or [""])[0], (qs.get("org") or [""])[0], (qs.get("finding") or [""])[0])
        return explain.view(e, *w) if w else None
    if path == "/api/updates":
        return e.updates.view()
    if path == "/api/lists":
        return dict(feeds=e.feeds.status, wall=wall(), checked=s.q("SELECT COUNT(*) n FROM remotes")[0]["n"],
                    hits=s.q("SELECT COUNT(*) n FROM findings WHERE kind='malware'")[0]["n"])
    if path == "/api/replay":
        a = (qs.get("at") or [""])[0]; a = int(a) if re.fullmatch(r"[0-9]{1,11}", a) else int(time.time()) - 86400; z = max(a + 86400, day_end(a) if a == tree.midnight_of(a) else 0)
        return s.q("""SELECT f.minute t, f.app, r.lat, r.lon, r.near, r.cc, r.city, r.org, SUM(f.bout) out, SUM(f.bin) "in", SUM(f.denied) denied, EXISTS(SELECT 1 FROM marks m WHERE m.app=f.app AND m.remote=f.remote) bad
            FROM flows f JOIN remotes r USING(remote) WHERE f.minute>=? AND f.minute<? AND r.lat IS NOT NULL GROUP BY f.minute/300, f.app, r.cc, r.city, r.near ORDER BY 1 LIMIT 20000""", a, z + 60)
    if path == "/api/cities":
        return cities(e, (qs.get("q") or [""])[0])
    return None


def names(e): return [d["name"] for d in e.devices.view()][1:]


def subject(e, app, org, finding):
    """What the page may ask about: only an app or a finding this Mac recorded, never free text."""
    if finding:
        f = e.s.q("SELECT f.kind, f.app, f.value, f.why, f.remote, f.detail, r.org FROM findings f LEFT JOIN remotes r USING(remote) WHERE f.id=?", int(finding) if str(finding).isdigit() else -1)
        return (f[0]["app"], f[0]["org"] or "", f[0]) if f else None
    known = e.s.q("SELECT 1 FROM flows f JOIN remotes r USING(remote) WHERE f.app=? AND r.org=? LIMIT 1", str(app), str(org))
    return (app, org) if known else None


_cities = []


def cities(e, q):
    q = q.strip().lower()
    if len(q) < 3:
        return []
    t = e.geo.city
    if not _cities:                      # one long text of names and their numbers, read once: a list of places would take 20 times the memory
        seen, text = set(), io.StringIO(); text.write("\n")
        for i in range(len(t.offsets) - 1):
            v = t.value(i); name = v[2].split(" (")[0]; k = hash((v[0], v[1], name))
            if name and k not in seen: seen.add(k); text.write(f"{name.lower()}\t{i}\n")
        _cities.append(text.getvalue())
    hit = [(m[1], int(m[2])) for m in re.finditer("\n(" + re.escape(q) + "[^\t\n]*)\t(\\d+)(?=\n)", _cities[0])]
    hit.sort(key=lambda c: (c[0] != q, len(c[0])))
    return [dict(label=v[2].split(" (")[0], region=v[1], cc=v[0], lat=v[3], lon=v[4]) for v in (t.value(i) for _, i in hit[:8])]


COMPANION = os.path.join(ROOT, "Mac Watch.app/Contents/MacOS/MacWatch")


def secret(path=None):
    """The key to this page, in a file only this account can read. Without it any program or other account on this Mac could read your history from the port."""
    path = path or os.path.join(DATA, "key")
    try:
        with open(path) as f: k = f.read().strip()
        if len(k) >= 32: return k
    except OSError: pass
    k = secrets.token_urlsafe(32)
    with os.fdopen(os.open(path, os.O_CREAT | os.O_WRONLY | os.O_TRUNC, 0o600), "w") as f: f.write(k)
    os.chmod(path, 0o600)
    return k


def sign(key, text): return hmac.new(key.encode(), text.encode(), hashlib.sha256).hexdigest()


def ticket(key, at=None):
    """What 'mac-watch' puts in the address it opens. Works once, for a minute, so the key itself never shows in a browser's history or a list of running programs."""
    at = f"{int(at or time.time())}-{secrets.token_hex(6)}"
    return at + "." + sign(key, at)


def phone_path(key):
    """Tailscale adds this to every request from your devices. It never reaches the phone, and it is not the key itself."""
    return "/" + hashlib.sha256(("phone " + key).encode()).hexdigest()[:40]


def caller(port):
    """The program at the other end of a connection from this Mac, if it runs under your own account."""
    try: t = subprocess.run(["/usr/sbin/netstat", "-anvW", "-p", "tcp"], capture_output=True, text=True, errors="replace", timeout=5).stdout
    except (OSError, subprocess.TimeoutExpired): return ""
    for line in t.splitlines():
        p = line.split()
        if len(p) > 10 and p[3] == f"127.0.0.1.{port}" and p[10].rpartition(":")[2].isdigit():
            pid = int(p[10].rpartition(":")[2]); return real_path(pid) if owner(pid) == os.getuid() else ""
    return ""


def own_browser(path):
    """Your browsers open this page without any step. Safari does its loading through a part of macOS, and Claude has a browser built in."""
    return is_browser(path) or path.startswith("/Applications/Claude.app/") or path.startswith("/System/") and path.endswith("/com.apple.WebKit.Networking")


def left(sock):
    """True when the other side already hung up."""
    try: return bool(select.select([sock], [], [], 0)[0]) and sock.recv(1, socket.MSG_PEEK) == b""
    except OSError: return True


def serve(e, hub, port, key=None, who=caller):
    allowed = {f"127.0.0.1:{port}", f"localhost:{port}"}; key = key or secret(); inside = phone_path(key)
    used, pass_ = set(), sign(key, "browser")       # what a browser keeps is not the key itself: it opens this page and nothing else
    keep = f"mac_watch={pass_}; HttpOnly; SameSite=Strict; Path=/api; Max-Age=34560000"

    class H(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"; timeout = 60      # a visitor that says nothing more is let go
        def log_message(self, *a): pass

        def send(self, code, body, kind="application/json"):
            if not isinstance(body, bytes):
                body = json.dumps(body, separators=(",", ":")).encode()
            small = len(body) > 4096 and kind.startswith(("application/json", "text/")) and re.search(r"\bgzip\b", self.headers.get("Accept-Encoding") or "")
            if small: body = gzip.compress(body, 4)      # a day of traffic is 1.6 MB, a phone gets a tenth of that
            self.send_response(code)
            if small: self.send_header("Content-Encoding", "gzip"); self.send_header("Vary", "Accept-Encoding")
            for k, v in (("Content-Type", kind), ("Content-Length", str(len(body))), ("Cache-Control", "no-store"), ("Content-Security-Policy", CSP),
                         ("X-Content-Type-Options", "nosniff"), ("Referrer-Policy", "no-referrer"), ("Cross-Origin-Resource-Policy", "cross-origin" if self.phone and self.path.split("?")[0] == "/favicon.ico" else "same-origin")):          # the saved page on your phone asks for this one picture to see whether the Mac answers
                self.send_header(k, v)
            if getattr(self, "welcome", False): self.welcome = False; self.send_header("Set-Cookie", keep)
            self.end_headers(); self.wfile.write(body)

        def unlocked(self):
            """Your phone comes in through Tailscale's private path. A browser of yours on this Mac is let in and remembered. Other programs, accounts and websites are not."""
            if self.phone: return True
            m = re.search(r"(?:^|;\s*)mac_watch=([\w-]+)", self.headers.get("Cookie") or "")
            if m and hmac.compare_digest(m[1], pass_): return True
            if self.headers.get("Sec-Fetch-Site") == "same-origin" and own_browser(who(self.client_address[1])): self.welcome = True; return True
            self.send(401, {"error": "locked"}); return False

        def ours(self):                  # stops other websites reaching in through the browser
            self.phone = False
            host, phone = self.headers.get("Host"), e.s.get("phone")
            if phone and host and host in (phone["host"], phone["host"].split(".")[0]):      # Tailscale names the person; only the owner may look
                self.phone = ok = self.headers.get("Tailscale-User-Login") == phone["user"] and hmac.compare_digest(self.path[:len(inside) + 1].encode(), (inside + "/").encode())
                if ok: self.path = self.path[len(inside):]
                self.origin = ("https://" if self.headers.get("X-Forwarded-Proto") == "https" else "http://") + host              # Tailscale's own tunnel encrypts both
            else:
                ok = host in allowed and "Tailscale-User-Login" not in self.headers
                self.origin = "http://" + (host or "")
            if not ok:
                self.close_connection = True; self.send(403, {"error": "wrong host"}); return False
            return True

        def do_GET(self):
            if not self.ours(): return
            u = urlparse(self.path)
            if u.path == "/" and u.query.startswith("open=") and not self.phone:
                t = u.query[5:]; at, _, proof = t.partition("."); m = re.fullmatch(r"([0-9]{1,12})-[0-9a-f]{12}", at)
                good = m and abs(time.time() - int(m[1])) < 60 and hmac.compare_digest(proof.encode(), sign(key, at).encode()) and t not in used
                if good: used.add(t)
                else:                                             # opened again from the history: the page itself says what to do
                    self.send_response(303); self.send_header("Location", "/"); self.send_header("Content-Length", "0"); return self.end_headers()
                self.send_response(303); self.send_header("Location", "/"); self.send_header("Set-Cookie", keep)
                self.send_header("Cache-Control", "no-store"); self.send_header("Referrer-Policy", "no-referrer"); self.send_header("Content-Length", "0"); return self.end_headers()
            if u.path in FILES:
                if u.path == "/app.js" and self.phone: e.s.set("pages", {**(e.s.get("pages") or {}), (self.headers.get("X-Forwarded-For") or "").split(",")[0].strip()[:45]: edition()})      # which version each of your devices has
                fn, kind = FILES[u.path]
                with open(os.path.join(WEB, fn), "rb") as f:
                    return self.send(200, f.read(), kind)
            if not self.unlocked(): return
            if u.path == "/api/live":
                return self.live()
            r = api(e, u.path, parse_qs(u.query))
            self.send(404, {"error": "not found"}) if r is None else self.send(200, r)

        def live(self):
            q = queue.Queue(200)
            self.send_response(200); self.send_header("Content-Type", "text/event-stream"); self.send_header("Cache-Control", "no-store")
            self.send_header("Connection", "close"); self.end_headers(); self.close_connection = True
            with hub.lock: hub.clients.add(q)
            try:
                while not getattr(q, "left", False):
                    try: self.wfile.write(f"data: {q.get(timeout=15)}\n\n".encode())
                    except queue.Empty: self.wfile.write(b": still here\n\n")
                    self.wfile.flush()
            except OSError: pass
            finally:
                with hub.lock: hub.clients.discard(q)

        def trusted(self): return self.headers.get("X-Mac-Watch") == "1" and self.headers.get("Origin") == self.origin

        def do_POST(self):
            if not self.ours(): return
            size = (self.headers.get("Content-Length") or "0").strip()
            if not re.fullmatch(r"[0-9]{1,12}", size) or self.headers.get("Transfer-Encoding"): self.close_connection = True; return self.send(400, {"error": "bad request"})
            n = int(size)
            u = urlparse(self.path); report = u.path == "/api/device"
            if n > (phone.LIMIT if report else 4096) or (report and not self.trusted()): self.close_connection = True; return self.send(413, {"error": "too large"})
            raw = self.rfile.read(n)
            if not self.trusted():
                return self.send(403, {"error": "not from this page"})
            notify = self.path == "/api/notify" and self.headers.get("Host") in allowed      # the companion app on this Mac, never a phone
            if notify:
                if not getattr(self, "companion", False): self.companion = who(self.client_address[1]) == COMPANION      # once per connection
                if not self.companion: return self.send(403, {"error": "not the companion app"})
            elif not self.unlocked(): return
            if report:
                d = (parse_qs(u.query).get("name") or [""])[0]
                return self.send(200, phone.save(e, d, raw)) if d in names(e) else self.send(400, {"error": "bad request"})
            try:
                b = json.loads(raw)
                if not isinstance(b, dict): raise ValueError("not a form")
                if notify:
                    e.alerts, e.alerts_at = bool(b.get("allowed")), time.time()
                    if not e.alerts: return self.send(200, [])
                    out, mark = e.waiting_notices(); arrived = False
                    try:
                        if not left(self.connection): self.send(200, out); arrived = True       # it gives up after 3 seconds, and then must get them again
                        else: self.close_connection = True
                    finally: mark(arrived)
                    return
                if self.path == "/api/explain":
                    w = subject(e, b.get("app", ""), b.get("org", ""), b.get("finding", ""))
                    return self.send(200, explain.ask(e, *w)) if w else self.send(400, {"error": "bad request"})
                if self.path == "/api/update": return self.send(200, {"ok": True}) if e.updates.click(str(b["what"]), str(b.get("name", ""))) else self.send(400, {"error": "bad request"})
                if self.path == "/api/reach":
                    do = {"connect": e.reach.connect, "test": e.reach.test, "off": e.reach.off}.get(b["do"]) if getattr(e, "reach", None) else None
                    return self.send(200, do()) if do else self.send(400, {"error": "bad request"})
                if self.path == "/api/lastview" and type(b.get("on")) is bool and getattr(e, "lastview", None): return self.send(200, e.lastview.switch(b["on"]))
                if self.path == "/api/act":      # these open or quit something on this Mac, so only its own page may ask
                    got = tree.act(e, str(b["what"]), str(b.get("app", ""))) if self.headers.get("Host") in allowed else None
                    return self.send(200, got) if got else self.send(400, {"error": "bad request"})
                if self.path == "/api/port":      # ends something on this Mac, so only its own page may ask
                    got = e.ports.stop(b.get("pid"), b.get("port"), b.get("since")) if self.headers.get("Host") in allowed and getattr(e, "ports", None) else None
                    return self.send(200, got) if got else self.send(400, {"error": "bad request"})
                if self.path == "/api/exit": return self.send(200, offer_exit(b.get("on") is True))
                if self.path == "/api/flag" and getattr(e, "agents", None): done = e.agents.answer(b.get("id"), b.get("ok") is not False, b.get("seen") is True); return self.send(200 if done else 400, {"ok": done})
                if self.path == "/api/finding" and b["status"] in ("open", "normal", "done"):
                    e.answer(int(b["id"]), b["status"])
                elif self.path == "/api/home" and "lat" in b and -90 <= float(b["lat"]) <= 90 and -180 <= float(b["lon"]) <= 180:
                    e.set_home(b["lat"], b["lon"], b["label"])
                elif self.path == "/api/home" and b.get("auto") is True:
                    e.home["fixed"] = False; e.s.set("home", e.home)
                    try: os.utime(os.path.join(ROOT, "data", "location.json"))      # makes the reader take it again
                    except OSError: pass
                else: return self.send(400, {"error": "bad request"})
            except (ValueError, KeyError, TypeError, OverflowError): return self.send(400, {"error": "bad request"})
            self.send(200, {"ok": True})

    class Server(ThreadingHTTPServer):
        request_queue_size = 128          # Python lets 5 wait. When several pages open at once the others would hang for seconds
        def handle_error(self, request, address):
            import sys
            if not isinstance(sys.exc_info()[1], ConnectionError): super().handle_error(request, address)      # a closed tab is not an error

    srv = Server(("127.0.0.1", port), H); srv.daemon_threads = True
    return srv
