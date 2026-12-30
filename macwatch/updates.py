"""What is out of date on this Mac, and which of it has known security holes. Checks by itself, installs only what you click.
Sent out: names and versions of public packages, to osv.dev. The heavy reading happens in a child process, so its memory is given back."""
import calendar, glob, gzip, json, os, plistlib, queue, re, shlex, shutil, subprocess, sys, time, urllib.error, urllib.request
from .apps import is_browser
from .geo import DATA, ROOT

HOME = os.path.expanduser("~")
KEV = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"      # holes that are used in real attacks
CASKS = "https://formulae.brew.sh/api/cask.json"
LATEST = "/Applications/Latest.app"
NPM_CACHE = os.path.join(DATA, "npm")         # its own, because the usual one often has files that belong to the administrator
WAIT = 3 * 86400            # a hijacked release is usually noticed within days, so a brand new version waits
DAY, WEEK, RETRY = 86400, 7 * 86400, 6 * 3600
LOCKS = {"package-lock.json", "yarn.lock", "pnpm-lock.yaml", "uv.lock", "poetry.lock", "Pipfile.lock", "Cargo.lock", "Gemfile.lock", "composer.lock", "go.mod"}
SKIP = {"node_modules", "Library", "Applications", "Desktop", "Documents", "Downloads", "Movies", "Music", "Pictures", "Public", "site-packages"}      # macOS would ask you before it lets anyone into Desktop, Documents and Downloads
DATA_ONLY = {"ca-certificates", "xorgproto"}       # lists and headers, numbered by date
RANK = {"CRITICAL": 9.5, "HIGH": 8, "MEDIUM": 5, "LOW": 2}


def env():
    node = sorted(glob.glob(HOME + "/.nvm/versions/node/*/bin"), key=lambda p: numbers(p.split("/")[-2]))[-1:]
    return {**os.environ, "PATH": ":".join(["/opt/homebrew/bin", "/usr/local/bin", *node, "/usr/bin", "/bin", "/usr/sbin", "/sbin"]), "HOMEBREW_NO_AUTO_UPDATE": "1", "HOMEBREW_NO_ANALYTICS": "1", "HOMEBREW_NO_ASK": "1",
            "HOMEBREW_NO_ENV_HINTS": "1", "HOMEBREW_NO_COLOR": "1", "PIP_DISABLE_PIP_VERSION_CHECK": "1", "PIP_NO_INPUT": "1", "NO_COLOR": "1",
            "npm_config_cache": NPM_CACHE}


def tool(name): return shutil.which(name, path=env()["PATH"])


def npms():
    """Every npm here: Homebrew's and nvm's each have their own global folder."""
    return [p for p in ("/opt/homebrew/bin/npm", "/usr/local/bin/npm", *[d + "/npm" for d in env()["PATH"].split(":") if "/.nvm/" in d]) if os.path.exists(p)]


def run(*cmd, timeout=300, cwd=None):
    """(code, output, errors). Low priority, and never waits for an answer."""
    try: r = subprocess.run(["/usr/bin/nice", "-n", "15", *cmd], capture_output=True, text=True, errors="replace", timeout=timeout, stdin=subprocess.DEVNULL, cwd=cwd,
                             env=dict(env(), PATH=os.path.dirname(cmd[0]) + ":" + env()["PATH"]) if cmd[0].endswith("/npm") else env())      # each npm needs the node next to it
    except subprocess.TimeoutExpired: return 124, "", "It took too long"
    except OSError as x: return 127, "", str(x)
    return r.returncode, r.stdout, r.stderr


def last(text):
    lines = [l.strip() for l in text.splitlines() if l.strip() and "complete log of this run" not in l and l.strip() != "npm error"]
    return next((l for l in reversed(lines) if re.match(r"(error|npm error)", l, re.I)), lines[-1] if lines else "No reason was given")[:300]


# ---- versions ----
def numbers(v): return [int(x) for x in re.findall(r"\d+", re.split(r"[,+]", str(v))[0])[:4]]
EARLY = re.compile(r"[^\d]{0,12}(\d+(?:\.\d+)*)[._-]?(?:(dev|alpha|beta|preview|pre|rc|next|canary|nightly|snapshot|experimental|insiders)[._-]?(\d*)|(a|b)(\d+))(?![a-z\d])", re.I)      # a letter alone, as in tmux 3.5a, comes after the release
def order(v):
    """1.2.0-rc.1 and 2.0b3 come before 1.2.0 and 2.0. Python's 1.3.0.post1 comes after 1.3.0."""
    m = re.match(r"([^+]*\d)[._-]?post[._-]?(\d*)(?![a-z\d])", str(v).strip(), re.I)
    if m: a, x = order(m[1]); return a, (*x, 1 + int((m[2] or "0")[:9]))
    m = EARLY.match(str(v).strip())
    if not m: return numbers(v), (9, 0)
    return numbers(m[1]), ({"a": 1, "alpha": 1, "b": 2, "beta": 2, "next": 2, "pre": 3, "preview": 3, "rc": 3}.get((m[2] or m[4]).lower(), 0), int((m[3] or m[5] or "0")[:9]))
def older(a, b):
    (a, x), (b, y) = order(a), order(b); n = max(len(a), len(b))
    return bool(a and b) and (a + [0] * (n - len(a)), x) < (b + [0] * (n - len(b)), y)
def plain(n): return re.sub(r"[-_.]+", "-", n).lower()


# ---- apps, in the child process ----
def fetch(url, limit):
    r = urllib.request.urlopen(urllib.request.Request(url, headers={"User-Agent": "update-check/1.0", "Accept-Encoding": "gzip"}), timeout=60)
    b = r.read(limit)
    return json.loads(gzip.decompress(b) if b[:2] == b"\x1f\x8b" else b)


def catalogue(casks):
    """{"Name.app": (token, version)} from Homebrew's public list of Mac apps."""
    out = {}
    for c in casks:
        if "@" in c["token"] or c.get("disabled") or c["version"] == "latest": continue
        for a in c.get("artifacts", []):
            for x in (a.get("app") or []) if isinstance(a, dict) else []:
                n = x if isinstance(x, str) else x.get("target") if isinstance(x, dict) else None
                if n: out.setdefault(os.path.basename(n), (c["token"], c["version"].split(",")[0]))
    return out


def version(p):
    try:
        with open(p + "/Contents/Info.plist", "rb") as f: return str(plistlib.load(f).get("CFBundleShortVersionString") or "")
    except (OSError, ValueError, plistlib.InvalidFileException): return None


def old_apps(known, folders=("/Applications", HOME + "/Applications")):
    """Installed apps that are behind. Apps from the App Store are left to the App Store."""
    out = []
    for p in sorted(p for f in folders for p in glob.glob(f + "/*.app") + glob.glob(f + "/*/*.app")):
        hit = known.get(os.path.basename(p))
        if not hit or os.path.exists(p + "/Contents/_MASReceipt"): continue
        have = version(p)
        if have is None: continue
        if older(have, hit[1]): out.append(dict(name=os.path.basename(p)[:-4], path=p, have=have, new=hit[1], token=hit[0], web=is_browser(p)))
    return out


# ---- packages, in the child process ----
def accounts(path=HOME + "/.config/gh/hosts.yml"):
    """Names of the GitHub accounts signed in here. Only the names are looked at."""
    try:
        with open(path) as f: text = f.read()
    except OSError: return set()
    return {m.lower() for m in re.findall(r"^\s+user: *(\S+)", text, re.M) + re.findall(r"^ {8}([\w-]+): *$", text, re.M)}


def mine(root, who):
    try:
        with open(os.path.join(root, ".git/config")) as f: m = re.findall(r"url = \S*github\.com[:/]([\w-]+)/", f.read())
    except OSError: return False
    return any(o.lower() in who for o in m)


def find(home=HOME, who=None, depth=5):
    """({name: folder} of Python environments, {name: [lock files]} of projects on your own GitHub accounts)"""
    who = accounts() if who is None else who; envs, locks = {}, {}
    def name(p, taken):
        n = os.path.basename(p); n = os.path.basename(os.path.dirname(p)) if n.lstrip(".") in ("venv", "env") else n
        return n if n not in taken else os.path.relpath(p, home)
    for p in sorted(glob.glob(home + "/.local/pipx/venvs/*")): envs[os.path.basename(p)] = p
    for top, dirs, files in os.walk(home):
        if "pyvenv.cfg" in files: envs[name(top, envs)] = top; dirs[:] = []; continue
        if os.path.isdir(top + "/.git") and top != home:
            if mine(top, who):
                got = [os.path.join(t, f) for t, d, fs in os.walk(top) if not d.__setitem__(slice(None), [x for x in d if x not in SKIP and (x[0] != "." or x == ".venv")]) for f in fs if f in LOCKS]
                if got: locks[name(top, locks)] = sorted(got)
            dirs[:] = [d for d in dirs if d in ("venv", ".venv", "env")]; continue
        dirs[:] = [d for d in dirs if d not in SKIP and (d[0] != "." or d == ".venv")] if top[len(home):].count("/") < depth else []
    return envs, locks


def dists(folder):
    out = {}
    for m in glob.glob(folder + "/lib/python*/site-packages/*.dist-info/METADATA"):
        with open(m, errors="replace") as f: s = f.read(4000)
        n, v = re.search(r"^Name: *(\S+)", s, re.M), re.search(r"^Version: *(\S+)", s, re.M)
        if n and v: out[n[1]] = v[1]
    return [("PyPI", n, v) for n, v in out.items()]


def globals_(root):
    """{package you installed: [everything in it]} for npm's global folder"""
    out = {}
    for top, dirs, files in os.walk(root):
        if os.path.basename(top) != "node_modules": continue
        for d in [x for d in dirs for x in ([d] if d[0] != "@" else [d + "/" + s for s in os.listdir(os.path.join(top, d))])]:
            try:
                with open(os.path.join(top, d, "package.json")) as f: j = json.load(f); n, v = j["name"], j["version"]
            except (OSError, ValueError, KeyError, TypeError): continue
            parts = os.path.relpath(os.path.join(top, d), root).split("/")
            out.setdefault("/".join(parts[:2]) if parts[0][0] == "@" else parts[0], set()).add(("npm", n, v))
    return {k: sorted(v) for k, v in out.items()}


def fix(name, have, vuln):
    """The first version without this hole, or None."""
    best = None
    for a in vuln.get("affected", []):
        if plain((a.get("package") or {}).get("name", "")) != plain(name): continue
        for r in a.get("ranges", []):
            if r.get("type") == "GIT": continue
            for e in r.get("events", []):
                f = re.sub(r"[-._]?(a|b|c|rc|alpha|beta|dev|pre)[-._]?\d*$", "", e.get("fixed") or "")        # fixed in a test version: take the finished one
                if f and older(have, f) and (best is None or older(f, best)): best = f
    return best


def judge(result, kev):
    """{file: [holes]} out of OSV-Scanner's answer."""
    out = {}
    for r in result.get("results") or []:
        for p in r["packages"]:
            k = p["package"]; vs = p.get("vulnerabilities") or []; ids = {v["id"]: [v["id"], *v.get("aliases", [])] for v in vs}
            groups = p.get("groups") or [dict(ids=[v["id"]]) for v in vs]; fixes = [fix(k["name"], k["version"], v) for v in vs]; best = None
            for f in fixes:
                if f and (best is None or older(best, f)): best = f
            hot = [f for v, f in zip(vs, fixes) if f and any(i in kev for i in ids[v["id"]])]; least = None
            for f in hot:
                if least is None or older(least, f): least = f
            worst = max([float(g["max_severity"]) for g in groups if re.fullmatch(r"[\d.]+", g.get("max_severity") or "")], default=0)
            out.setdefault(r["source"]["path"], []).append(dict(name=k["name"], have=k["version"], to=best, least=least, n=len(groups), worst=worst, left=sum(f is None for f in fixes),
                exploited=sorted({i for v, f in zip(vs, fixes) for i in ids[v["id"]] if i in kev and f}), evil=any(i.startswith("MAL-") for i in ids)))
    return {f: sorted(h, key=lambda x: (not x["evil"], not x["exploited"], -x["worst"], x["name"].lower())) for f, h in out.items()}


def aged(): return "--before=" + time.strftime("%Y-%m-%d", time.localtime(time.time() - WAIT))


def newer(npm):
    """{package: (installed, newest)} for npm's global folder. Brand new versions are left out."""
    try: return {n: (v["current"], v["latest"]) for n, v in json.loads(run(npm, "outdated", "-g", "--json", aged(), timeout=120)[1] or "{}").items() if older(v["current"], v["latest"])}
    except (ValueError, KeyError, AttributeError, TypeError): return None


def locked(root):
    """npm's global folder, or the folder for its commands, belongs to the administrator. Then npm cannot update anything there without a password."""
    return not all(os.access(p, os.W_OK) for p in (root, os.path.join(os.path.dirname(os.path.dirname(root)), "bin")))


def packages(work, scanner, npms, kev, home=HOME):
    envs, locks = find(home); news = {}; shut = set(); lists = {("python", n): (p, dists(p)) for n, p in envs.items()}
    for npm in npms:
        code, root, _ = run(npm, "root", "-g", timeout=60)
        got = newer(npm)
        if code == 0 and locked(root.strip()): shut.add(npm)
        for n, l in globals_(root.strip()).items() if code == 0 and os.path.isdir(root.strip()) else (): lists[("npm", n if ("npm", n) not in lists else f"{n} ({'nvm' if '/.nvm/' in npm else os.path.dirname(npm)})")] = (npm, l); news[npm, n] = got.get(n) if got is not None else ("", "latest")
    shutil.rmtree(work, ignore_errors=True); os.makedirs(work); where, args = {}, []
    for i, (key, (path, rows)) in enumerate(lists.items()):
        if not rows: continue
        f = os.path.join(work, f"{i}.json"); where[f] = (*key, path); args += ["-L", "osv-scanner:" + f]
        with open(f, "w") as o: json.dump({"results": [{"source": {"path": f, "type": "lockfile"}, "packages": [{"package": {"name": n, "version": v, "ecosystem": e}} for e, n, v in rows]}]}, o)
    for n, files in locks.items():
        for f in files: where[f] = ("project", n, f); args += ["-L", f]
    if not args: return dict(checked=0, places=[])
    code, _, err = run(scanner, "scan", "source", "--no-resolve", "--format", "json", "--output-file", work + "/out.json", *args, timeout=600)
    if code not in (0, 1): raise RuntimeError(last(err))
    with open(work + "/out.json") as f: found = judge(json.load(f), kev)
    shutil.rmtree(work, ignore_errors=True); real = {os.path.realpath(k): v for k, v in where.items()}
    places = [dict(kind=real[p][0], name=real[p][1], path=real[p][2], holes=h, new=news.get((real[p][2], real[p][1].split(" (")[0])), admin=real[p][2] in shut) for p, h in ((os.path.realpath(k), v) for k, v in found.items()) if p in real]
    return dict(checked=sum(len(l) for _, l in lists.values()), places=sorted(places, key=lambda p: (p["kind"], p["name"].lower())))


def holes(result, kev):
    """{formula: number, worst, exploited} out of 'brew vulns'. It matches by source code, so a hole in GitLab can land on Ruby: an attack only counts when it names the package."""
    out = {}
    for f in result.get("findings") or []:
        vs = f["vulnerabilities"]; name = f["formula"].split("@")[0]
        hit = sorted({i for v in vs for i in [v["id"], *v.get("aliases", [])] if re.search(rf"(?<!\w){re.escape(name.lower())}(?!\w)", kev.get(i, ""))})
        if vs: out[f["formula"]] = dict(n=len(vs), worst=max(RANK.get(v.get("severity"), 0) for v in vs), exploited=hit)
    return out


def leap(a, b, strict=False):
    """A new main version can change how a tool works. So can replacing a build of your own, like 2.3.3+abc. strict: below 1.0 the second number counts as well, as Python and Node packages mean it."""
    own = "+" in a; a, b = (numbers(v) + [0, 0] for v in (a, b))
    return own or a[0] != b[0] or strict and a[0] == 0 and a[1] != b[1]


def jumps(outdated, installed):
    """{formula: [everything that has to be updated with it, what of that moves to a new main version]}.
    A shared library can change under every tool that uses it, so this follows both what a tool needs and what needs that."""
    old = {f["name"]: (f["installed_versions"][-1], f["current_version"]) for f in outdated if f["installed_versions"]}; near = {}
    for f in installed:
        for d in set(f.get("dependencies") or []) | {d["full_name"].split("/")[-1] for i in f["installed"][-1:] for d in i.get("runtime_dependencies") or []}:
            if f["name"] in old and d in old: near.setdefault(f["name"], set()).add(d); near.setdefault(d, set()).add(f["name"])
    back = {n for n, (a, b) in old.items() if older(b, a)}; big = {n for n, (a, b) in old.items() if n in back or leap(a, b) and n not in DATA_ONLY}; out = {}
    for n in old:
        got, todo = {n}, [n]
        while todo:
            x = todo.pop()
            if x in DATA_ONLY or x in back and x != n: continue         # nothing links to a list, and Homebrew does not go back to an older version by itself
            for y in near.get(x, ()):
                if y not in got: got.add(y); todo.append(y)
        got -= back - {n}
        out[n] = [sorted(got), [f"{x} {old[x][0]} {'back ' if x in back else ''}to {old[x][1]}" for x in sorted(got & big, key=lambda x: (x != n, x))]]
    return out


def commands(prefix):
    """{command: the formula it belongs to}"""
    out = {}
    for p in glob.glob(prefix + "/bin/*"):
        m = re.search(r"/Cellar/([^/]+)/", os.readlink(p)) if os.path.islink(p) else None
        if m: out[os.path.basename(p)] = m[1]
    return out


def lost(prefix):
    """{(formula, library)} for every program and library from Homebrew that no longer finds one it needs, so it cannot start."""
    files = sorted({os.path.realpath(f) for k in glob.glob(prefix + "/opt/*") for d in ("bin", "sbin", "lib") for f in glob.glob(f"{k}/{d}/*") if d != "lib" or f.endswith(".dylib")}); out = set()
    for i in range(0, len(files), 200):
        name = ""
        for l in run("/usr/bin/otool", "-L", *files[i:i + 200], timeout=120)[1].splitlines():
            if not l.startswith("\t"): m = re.search(r"/Cellar/([^/]+)/", l); name = m[1] if m else name; continue
            p = l.strip().split(" (")[0]
            if p.startswith(prefix) and not os.path.exists(p): out.add((name, os.path.basename(p)))
    return out


def child(what):
    """One heavy job, its small answer on standard output."""
    if what == "apps": return old_apps(catalogue(fetch(CASKS, 60_000_000)))
    if what == "jumps":
        (_, a, e1), (_, b, e2) = run(tool("brew"), "outdated", "--json=v2", "--formula"), run(tool("brew"), "info", "--json=v2", "--installed")
        if not a or not b: raise RuntimeError(last(e1 + e2))
        return jumps(json.loads(a)["formulae"], json.loads(b)["formulae"])
    kev = {v["cveID"]: f"{v['vendorProject']} {v['product']}".lower() for v in fetch(KEV, 30_000_000)["vulnerabilities"]}
    if len(kev) < 1000: raise ValueError("The list of attacks looks incomplete")
    if what == "brew":
        code, out, err = run(tool("brew"), "vulns", "--json", timeout=900)
        if not out.lstrip().startswith("{"): raise RuntimeError(last(err))
        return holes(json.loads(out), kev)
    return packages(os.path.join(DATA, "scan"), tool("osv-scanner"), npms(), kev)


def ask(what):
    code, out, err = run(sys.executable, "-m", "macwatch.updates", what, timeout=1200, cwd=ROOT)
    if code: raise RuntimeError(last(err))
    return json.loads(out)


# ---- installing, only after a click ----
def young(name, version, get=fetch):
    """Was this version put on PyPI less than three days ago? When PyPI does not say, it counts as new. One that does not exist is left for pip to refuse."""
    try: times = [u["upload_time_iso_8601"][:19] for u in get(f"https://pypi.org/pypi/{name}/{version}/json", 30_000_000)["urls"]]
    except urllib.error.HTTPError as x: return x.code != 404
    except Exception: return True
    return not times or time.time() - calendar.timegm(time.strptime(min(times), "%Y-%m-%dT%H:%M:%S")) < WAIT


def repair(python, todo, say, go=run, new=young):
    """Installs the first safe version of each package. If that breaks another package, the old version comes back.
    todo: [(name, the version without any known hole, the lowest one without the hole under attack or None)]"""
    def broken(): return set(go(python, "-m", "pip", "check", timeout=300)[1].splitlines())
    def freeze(): return {plain(m[1]): (m[1], m[2]) for m in re.finditer(r"^([\w.-]+)==(\S+)$", go(python, "-m", "pip", "list", "--format=freeze", timeout=300)[1], re.M)}
    before, had, fixed, kept, early = broken(), freeze(), [], [], []
    if not had: raise RuntimeError("The Python in this environment does not start, or it has no pip. Nothing was changed")
    for i, (name, to, hot) in [(i, (n, v, v == vs[1])) for i, (n, *vs) in enumerate(todo) for v in dict.fromkeys(filter(None, vs))]:
        if name in fixed: continue
        say(f"{name}, {i + 1} of {len(todo)}")
        if not hot and new(name, to): early.append(name); continue          # a hole under attack does not wait
        code, _, err = go(python, "-m", "pip", "install", "--prefer-binary", f"{name}=={to}", timeout=900); now, bad = freeze(), broken()
        if code or bad - before:
            changed = [f"{n}=={v}" for k, (n, v) in had.items() if now.get(k, ("", ""))[1] != v]; added = [now[k][0] for k in now if k not in had]
            if changed: go(python, "-m", "pip", "install", "--no-deps", "--prefer-binary", *changed, timeout=900)
            if added: go(python, "-m", "pip", "uninstall", "-y", *added, timeout=300)
            kept.append(name)
        else: before, had = bad, now; fixed.append(name)
    return len(fixed), *([n for n in dict.fromkeys(l) if n not in fixed] for l in (kept, early))


class Updates:
    def __init__(self, engine):
        self.e, self.jobs, self.queue, self.tried, self.began, self.busy = engine, {}, queue.Queue(), {}, time.monotonic(), ""
        self.state = engine.s.get("updates") or {}
        if self.state.get("doing"):            # the Mac or this app was restarted in the middle: look again before showing anything as done
            if not self.state["doing"].startswith("check"): self.jobs[self.state["doing"]] = dict(state="failed", text="A restart got in the way. Press it again", at=int(engine.now()))
            self.save(doing="", light_at=0, deep_at=0)

    def save(self, **k): self.state = {**self.state, **k}; self.e.s.set("updates", self.state)

    # ---- looking ----
    def light(self, go=run, look=ask):
        """Every day: what has a newer version."""
        now, seen, errors = int(self.e.now()), self.e.s.get("update_seen"), {}
        brew, rows, casks = tool("brew"), [], {}
        if brew:
            code, _, err = go(brew, "update", "--quiet", timeout=600)
            if code: errors["brew"] = last(err)
            code, out, err = go(brew, "outdated", "--json=v2", "--greedy", timeout=300)
            if code and not out: raise RuntimeError(last(err))
            d = json.loads(out); rows = [dict(name=f["name"], have=f["installed_versions"][-1], new=f["current_version"]) for f in d["formulae"] if not f["pinned"] and f["installed_versions"]]
            casks = {c["name"]: c for c in d["casks"]}
            try: big = look("jumps") if rows else {}
            except Exception as x: big = {}; errors["jumps"] = str(x)[:200]
            for r in rows: r["with"], r["big"] = big.get(r["name"]) or (None, None)          # None: not known, so it is left out of the buttons for many at once
        try: apps = look("apps"); first = not self.state.get("apps_seen"); self.save(apps_seen=True)
        except Exception as x: apps = [a for a in self.state.get("apps", []) if a.get("path") and os.path.exists(a["path"])]; errors["apps"] = str(x)[:200]; first = False
        for a in apps: a["brew"] = a["token"] in casks
        named = {a["token"] for a in apps}
        for t, c in casks.items():
            if not c["installed_versions"]: continue
            folder = [p for p in glob.glob(f"/opt/homebrew/Caskroom/{t}/*/*.app") + glob.glob(f"/usr/local/Caskroom/{t}/*/*.app") if os.path.exists(p)]
            have, new = str(c["installed_versions"][-1]).split(",")[0], c["current_version"].split(",")[0]
            if t in named or new == "latest" or any(os.path.exists(p + "/Contents/_MASReceipt") for p in folder): continue
            if folder:          # an app that updated itself is not behind, whatever Homebrew remembers. The new version can have another file name, so the public list alone misses some
                have = next((v for v in map(version, folder) if v), "")
                if not older(have, new): continue
            apps.append(dict(name=os.path.basename(folder[0])[:-4] if folder else t, path=folder[0] if folder else "", have=have, new=new, token=t, web=False, brew=True))
        fresh = {f"{x['name']} {x['new']}": (seen or {}).get(f"{x['name']} {x['new']}", 0 if seen is None or first and x in apps else now) for x in rows + apps}
        self.e.s.set("update_seen", fresh)
        for x in rows + apps: x["since"] = fresh[f"{x['name']} {x['new']}"]
        self.save(brew=rows, apps=sorted(apps, key=lambda a: (not a["web"], a["name"].lower())), light_at=now, light_error=errors)

    def deep(self, look=ask):
        """Every week: which of it has known holes."""
        errors, got = {}, {}
        for what, need in (("brew", "brew"), ("packages", "osv-scanner")):
            if not tool(need): continue          # nothing was looked at, so nothing is called fixed
            try: got[what] = look(what)
            except Exception as x: errors[what] = str(x)[:200]
        if errors and not got: raise RuntimeError("; ".join(errors.values()))
        self.save(deep_error=errors, **({"holes": got["brew"]} if "brew" in got else {}), **({"packages": got["packages"]} if "packages" in got else {}), **({} if errors else {"deep_at": int(self.e.now())}))
        self.tell()

    def tell(self):
        """Only holes that are used in real attacks and have a fix, and packages that are malware themselves. The rest waits in the list."""
        now = {}
        behind = {r["name"] for r in self.state.get("brew", [])}
        for f, h in self.state.get("holes", {}).items():
            if h["exploited"] and f in behind: now[("Homebrew", f)] = ("look", f"{f} from Homebrew has a security hole that is used in real attacks. An update is ready", h["exploited"])
        for p in self.state.get("packages", {}).get("places", []):
            for h in p["holes"]:
                if h["evil"]: now[(p["name"], h["name"])] = ("danger", f"{h['name']} {h['have']} in {p['name']} is a known malicious package", [])
                elif h["exploited"] and h["to"]: now[(p["name"], h["name"])] = ("look", f"{h['name']} {h['have']} in {p['name']} has a security hole that is used in real attacks. Version {h['to']} fixes it", h["exploited"])
        for f in self.e.s.q("SELECT app, value FROM findings WHERE kind='patch' AND status='open'"):
            if (f["app"], f["value"]) not in now: self.e.over("patch", f["app"], f["value"], f"{f['value']} in {f['app']} is fixed or gone")
        for (app, value), (level, why, ids) in now.items(): self.e.alert("patch", level, app, value, why, detail="\n".join(ids))

    # ---- doing ----
    def ready(self, x): return self.e.now() - x.get("since", 0) >= WAIT or bool(self.state.get("holes", {}).get(x["name"], {}).get("exploited"))

    def pick(self, name):
        """One formula, or all that can be updated without a new main version of anything."""
        rows, bad = [r for r in self.state.get("brew", []) if self.ready(r) and r.get("big") == []], self.state.get("holes", {})
        if name[:1] != "*": return [r["name"] for r in self.state.get("brew", []) if r["name"] == name]
        return [r["name"] for r in rows if name == "*" or r["name"] in bad]

    def click(self, what, name="", start=subprocess.run):
        """A button on the page. Only things this Mac found itself can be named. True when it was accepted."""
        s = self.state; app = next((a for a in s.get("apps", []) if a["name"] == name), None)
        if what == "open" and app and app["path"]: start(["/usr/bin/open", app["path"]], capture_output=True, timeout=20); return True
        if what == "latest" and os.path.isdir(LATEST): start(["/usr/bin/open", LATEST], capture_output=True, timeout=20); return True
        if what == "store": start(["/usr/bin/open", "macappstore://showUpdatesPage"], capture_output=True, timeout=20); return True
        if what == "cask":            # in Terminal: macOS lets it replace apps, and some ask for your password
            names = [a["token"] for a in s.get("apps", []) if a.get("brew") and (a is app or name == "*" and self.ready(a))]
            if not names: return False
            f = os.path.join(DATA, "update.command"); line = " ".join(map(shlex.quote, [tool("brew") or "brew", "upgrade", "--cask", *names]))
            with open(f, "w") as o: o.write(f"#!/bin/sh\nexport HOMEBREW_NO_AUTO_UPDATE=1\nclear\necho 'Updating {len(names)} from Homebrew. Close this window when it is done.'\n{line}\n")
            os.chmod(f, 0o700); start(["/usr/bin/open", "-a", "Terminal", f], capture_output=True, timeout=20); return True
        ok = what == "check" or what == "brew" and bool(self.pick(name)) or what in ("python", "npm") and self.place(what, name) is not None
        key = f"{what}:{name}"
        if not ok or self.jobs.get(key, {}).get("state") in ("waiting", "running"): return ok
        self.jobs[key] = dict(state="waiting", text="Waiting for its turn"); self.queue.put((key, what, name)); return True

    def place(self, what, name):
        """An environment, or "environment|package" for one package in it. None when this Mac did not find it."""
        n, _, one = name.partition("|")
        p = next((p for p in self.state.get("packages", {}).get("places", []) if p["kind"] == what and p["name"] == n), None)
        if p and one: p = dict(p, holes=[h for h in p["holes"] if h["name"] == one])
        elif p and what == "python": p = dict(p, holes=[h for h in p["holes"] if h["to"] and not leap(h["have"], h["to"], True)])
        return p if p and p["holes"] and not p.get("admin") else None

    def work(self, key, what, name, go=run):
        job = self.jobs[key]; self.save(doing=key); job.update(state="running", text="Checking" if what == "check" else "Updating"); ok, text = True, "Done"
        def say(t): job["text"] = t
        if what == "check": self.light(); say("Looking for known holes, this takes a few minutes"); self.deep(); text = "Checked"
        elif what == "brew":
            names = self.pick(name); every = sorted({y for r in self.state["brew"] if r["name"] in names for y in r.get("with") or [r["name"]]}); prefix = os.path.dirname(os.path.dirname(tool("brew"))); had, gone = commands(prefix), lost(prefix); say(f"Updating {len(names)} with Homebrew" if len(names) > 1 else "Updating")
            code, out, err = go(tool("brew"), "upgrade", "--formula", *every, timeout=4 * 3600); say("Checking that everything still starts")
            for f in sorted({f for c, f in had.items() if commands(prefix).get(c, f) != f and os.path.exists(f"{prefix}/opt/{f}")}): go(tool("brew"), "unlink", f); go(tool("brew"), "link", "--overwrite", f)          # a new Python came along and took over python3: give it back
            gone = sorted({f for f, _ in lost(prefix) - gone}); self.light(go); left = [n for n in names if any(r["name"] == n for r in self.state["brew"])]
            ok = not left and not gone; text = f"{len(names) - len(left)} updated" + (f". A shared library changed and these no longer start: {', '.join(gone)}. Press Update next to them" if gone else "") + (f", {len(left)} not: {', '.join(left[:6])}. {last(err)}" if left else ""); self.save(holes={k: v for k, v in self.state.get("holes", {}).items() if k not in names or k in left}); self.tell()
        else:
            place = self.place(what, name)
            if what == "python":
                done, kept, early = repair(place["path"] + "/bin/python", [(h["name"], h["to"], h.get("least")) for h in place["holes"] if h["to"]], say, go)
                ok = bool(done) or not kept; text = f"{done} fixed" + (f". Brand new, so they wait three days: {', '.join(early)}" if early else "") + (f". Left as they were, because the new version does not exist here or does not fit with the rest: {', '.join(kept)}" if kept else "")
            else:
                code, out, err = go(place["path"], "install", "-g", "--no-fund", "--no-audit", aged(), f"{name.split(' (')[0]}@{(place.get('new') or (0, 'latest'))[1]}", timeout=900); ok, text = code == 0, "Updated" if code == 0 else last(err); shutil.rmtree(NPM_CACHE, ignore_errors=True)
            if tool("osv-scanner"): say("Checking the result"); self.save(packages=ask("packages")); self.tell()
        job.update(state="done" if ok else "failed", text=text, at=int(self.e.now()))

    def due(self, what, every):
        return self.e.now() - self.state.get(what + "_at", 0) > every and time.monotonic() - self.tried.get(what, -RETRY) >= RETRY

    def run(self, stop):
        while not stop.is_set():
            try: key, what, name = self.queue.get(timeout=5)
            except queue.Empty:
                if time.monotonic() - self.began < 240: continue          # let the Mac settle after login
                for part, every in (("light", DAY), ("deep", WEEK)):
                    if self.due(part, every):
                        self.tried[part] = time.monotonic(); self.busy = part
                        try: getattr(self, part)()
                        except Exception as x: print("updates:", part, type(x).__name__, x, file=sys.stderr, flush=True)
                        finally: self.busy = ""
                continue
            try: self.work(key, what, name)
            except Exception as x: self.jobs[key] = dict(state="failed", text=str(x)[:300] or type(x).__name__, at=int(self.e.now()))
            self.save(doing="")

    def late(self):
        return self.e.now() - max(self.state.get("deep_at", 0), self.e.s.get("started") or self.e.now()) > 3 * WEEK

    def view(self):
        s, bad = self.state, self.state.get("holes", {})
        safe = {w: self.pick(w) for w in ("*", "*holes")}
        rows = [dict(r, wait=not self.ready(r), holes=bad.get(r["name"])) for r in s.get("brew", [])]
        rows.sort(key=lambda r: (not r["holes"], not (r["holes"] or {}).get("exploited"), -(r["holes"] or {}).get("worst", 0), r["name"]))
        behind = {r["name"] for r in rows}
        return dict(light_at=s.get("light_at"), deep_at=s.get("deep_at"), errors={**s.get("light_error", {}), **s.get("deep_error", {})}, busy=self.busy, jobs=self.jobs, brew=rows, nofix=sorted(k for k in bad if k not in behind),
                    apps=[dict({k: v for k, v in a.items() if k != "path"}, wait=not self.ready(a), can=bool(a["path"])) for a in s.get("apps", [])], safe={k: len(v) for k, v in safe.items()},
                    places=[dict(p, command=f"sudo -H {p['path']} install -g {p['name'].split(' (')[0]}@{p['new'][1]}" if p.get("admin") and p.get("new") else None, leap=bool(p.get("new") and p["new"][0]) and leap(*p["new"], True), holes=[dict(h, leap=bool(h["to"]) and leap(h["have"], h["to"], True)) for h in p["holes"]]) for p in s.get("packages", {}).get("places", [])], checked=s.get("packages", {}).get("checked", 0),
                    scanner=bool(tool("osv-scanner")), homebrew=bool(tool("brew")), latest=os.path.isdir(LATEST))


if __name__ == "__main__": print(json.dumps(child(sys.argv[1])))
