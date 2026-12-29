"""Which steps of an AI agent deserve a look: secrets it opened, things it deleted, protected places it changed, what it sent out, and keys that ended up in the chat.
Ordinary work passes without a word: reading, building, testing, pushing its own branch, tidying up its own files or temporary ones.
A command is taken apart first, so a word inside quotes, a search pattern or a script being written does not count. What a script does inside cannot be read from here."""
import fnmatch, os, re, shlex

HOME = os.path.expanduser("~")
TEMP = re.compile(r"^(/private)?/(tmp|var/folders|var/tmp)(/|$)|(^|/)(node_modules|__pycache__|\.pytest_cache|\.next|\.cache|dist|build|target|DerivedData|[\w.]*_cache|\.venv|venv|coverage|htmlcov|\.coverage|[^/]*\.egg-info|\.turbo|\.parcel-cache|\.DS_Store|Caches|_cacache|_npx)(/|$)|\.(pyc|log|tmp|pid|png|jpg|mjs)$")
PLACES = [(re.compile(p), n) for p, n in (
    (r"(^|/)\.ssh/(?!known_hosts|config$|authorized_keys|[^/]*\.pub$)[^/]+$|(^|/)id_(rsa|ed25519|ecdsa)$", "an SSH key"), (r"(^|/)\.aws/credentials|(^|/)\.config/gcloud/|(^|/)\.azure/|(^|/)\.kube/config", "cloud keys"),
    (r"(^|/)\.env(\*|\.\*|\.\{[^/]*|\.(?!example|sample|template|dist|test)[\w-]+)?$|(^|/)\.dev\.vars$", "a file with secrets"), (r"(^|/)(\.netrc|\.pypirc|\.pgpass|\.git-credentials|\.docker/config\.json|\.config/gh/hosts\.yml|\.claude/\.credentials\.json|\.cargo/credentials(\.toml)?|\.vault-token)$|^" + re.escape(HOME) + r"/\.npmrc$", "saved sign-ins"),
    (r"Library/Keychains/|\.keychain(-db)?$", "the Keychain"), (r"/(Login Data|Web Data|Cookies|logins\.json|key4\.db|cookies\.sqlite)( .*)?$", "a browser's passwords or cookies"), (r"\.(p12|pfx|p8|jks|keystore|kdbx)$|(^|/)\.gnupg/private-keys|(^|/)[\w.-]*(private|secret)[\w.-]*\.(pem|key)$", "a private key"),
    (r"(?i)(wallet\.dat|/(Exodus|Electrum|Ledger Live|atomic)/)", "a crypto wallet"),
    (r"Library/(Messages|Mail)/|Library/Application Support/AddressBook/|group\.com\.apple\.notes/", "your messages, mail, contacts or notes"), (r"(^|/)\.(zsh|bash)_history$", "what you typed in the terminal"))]
FOLDERS = [(re.compile(p), n) for p, n in ((r"(^|/)\.ssh/$", "your SSH keys"), (r"(^|/)\.(aws|azure|kube)/$|\.config/gcloud/$", "cloud keys"), (r"(^|/)\.gnupg/$", "your signing keys"), (r"Library/Keychains/$", "the Keychain"))]
GUARDED = [(re.compile(p), n) for p, n in (
    (r"^(~|" + re.escape(HOME) + r")/\.(zshrc|zprofile|zshenv|bashrc|bash_profile|profile)$", "the start-up of your terminal"), (r"Library/Launch(Agents|Daemons)/", "what starts by itself"), (r"^/(private/)?etc/", "macOS's own settings"), (r"(^|/)\.ssh/", "your SSH folder"),
    (r"(^|/)\.git/hooks/", "scripts that Git runs"), (r"(^|/)\.claude/(settings[\w.]*\.json|hooks/)|(^|/)\.mcp\.json$", "Claude's own settings"))]
READERS = {"cat", "less", "more", "head", "tail", "bat", "cp", "mv", "scp", "rsync", "grep", "rg", "egrep", "sed", "awk", "source", ".", "strings", "xxd", "base64", "open", "zip", "tar", "sqlite3", "jq", "tee", "ditto", "openssl", "age", "gpg", "vim", "nano", "code", "fgrep", "cut", "sort", "tr", "pbcopy", "hexdump", "od", "plutil", "dotenv", "ln", "nl", "diff", "paste", "rev", "perl"}
FIRST = {"sudo", "nohup", "nice", "time", "command", "exec", "env", "builtin", "caffeinate", "timeout", "gtimeout", "xargs", "parallel", "doas", "arch", "stdbuf", "then", "do", "else", "if", "while", "!", "{", "("}
MAYBE_RAW = re.compile(rb"AKIA|ASIA|gh[opsu]_|github_pat_|sk-|[sr]k_live_|xox[abprs]-|glpat-|npm_|:AA|PRIVATE KEY|SG\.|hf_|gsk_|GOCSPX-|dop_v1_|pypi-|shpat_|whsec_|(?i:aws_secret)|://[^\s/@\"]{1,80}:[^\s/@\"]{6,80}@|\d{4}[ -]\d{4}[ -]\d{4}|(?i:aadhaar|aadhar|uidai|cvv|visa|permanent account|pass(?:w|c| is|:))|\bPAN\b")
LOCAL = re.compile(r"^(\w+://)?([^/@]*@)?(localhost|127\.|172\.(1[6-9]|2\d|3[01])\.|\[::1\]|0\.0\.0\.0|10\.|192\.168\.|100\.)|\.(local|test|internal)([:/]|$)", re.I)


CLOUD_NAMES = {"aws", "gsutil", "az", "terraform", "tofu", "pulumi", "kubectl", "helm", "heroku", "firebase", "wrangler", "cf", "vercel", "netlify", "fly", "flyctl", "supabase", "doctl", "rclone", "eksctl", "gcloud"}
WRAP = {"npx", "bunx", "uvx", "pnpm", "yarn", "npm"}
TAKES = {"sudo": ("-u", "-g", "-p", "-h", "-C"), "doas": ("-u",), "xargs": ("-I", "-n", "-P", "-L", "-s", "-J", "-R", "-E"), "nice": ("-n",), "timeout": ("-s", "-k"), "gtimeout": ("-s", "-k"), "env": ("-u",), "npx": ("-p", "--package"),      # options followed by a value
         "ssh": ("-i", "-p", "-l", "-o", "-F", "-J", "-L", "-R", "-D", "-W", "-b", "-c", "-E", "-m", "-S"), "gh": ("-R", "--repo"), "curl": tuple("-o -H -X -d -F -T -u -A -e -b -c -w -m -x --output --header --request --data --data-binary --data-raw --data-urlencode --json --form --user --user-agent --referer --cookie --cookie-jar --write-out --max-time --connect-timeout --retry --proxy --cacert --cert --key --resolve".split()),
         "nc": ("-w", "-i", "-s", "-p", "-q", "-X", "-x", "-G"), "grep": ("-e", "-f", "-A", "-B", "-C", "-m"), "sed": ("-e", "-f"), "awk": ("-F", "-v", "-f"), "perl": ("-e", "-pe", "-ne"), "clone": ("--depth", "-b", "--branch", "-o", "--origin", "--reference", "-c", "-j", "--jobs", "--filter")}
PERSONAL = [os.path.join(HOME, d) for d in ("Documents", "Desktop", "Pictures", "Movies", "Music")]
MAKES = re.compile(r"\b(mkdir|clone|cp|unzip|touch|curl|wget)\b|>")
BROAD = {HOME, *(os.path.join(HOME, d) for d in ("Downloads", "Documents", "Desktop", "Library", "Pictures", "Movies", "Music")), "/", "/Users", "/Applications"}      # too wide to be a project
WORTH = re.compile(r"\b(doas|su|parallel|prisma|redis-cli|dropdb|tmutil|sysadminctl|profiles|kextload|kmutil|socketfilterfw|gpg|tailscale|devtunnel|serverless|sst|surge|gh-pages|fastlane|altool|notarytool|pod|twine|claude|codex|gemini|npm|printenv|bypassPermissions|rm|unlink|srm|shred|trash|truncate|sudo|git|find|diskutil|dd|docker|spctl|csrutil|tccutil|pfctl|fdesetup|nvram|xattr|launchctl|crontab|defaults|networksetup|systemsetup|scutil|pmset|dscl|publish|upload|push|scp|sftp|rsync|deploy|gh|ngrok|cloudflared|localtunnel|lt|security|sshpass|chmod|eval|ssh|osascript|nc|ncat|netcat|mail|sendmail|mutt|psql|mysql|mariadb|mongosh|mongo|bq|sqlite3|op|pass|bw|vault|" + "|".join(sorted(CLOUD_NAMES)) + r")\b|\b(sh|bash|zsh|python3?|node|perl|ruby)\b|\$\{?\w*(KEY|TOKEN|SECRET|PASSW)|--dangerously|--yolo|--post-file|--form|--data| -F | -T | -d |(?i:_history|Library/(Messages|Mail)|addressbook|apple\.notes|web data|\.(ssh|aws|env|dev\.vars|p8|pgpass|vault-token|cargo|netrc|npmrc|pypirc|git-credentials|kube|azure|gnupg|docker|claude|mcp\.json|git/hooks|zshrc|zprofile|zshenv|bashrc|bash_profile|profile|p12|pfx|jks|keystore|kdbx|pem|key|Trash)\b|keychain|login data|cookies|wallet|gcloud|launch(agents|daemons)|/etc/|hosts\.yml|exodus|electrum|ledger)")


WORD = re.compile(r"""\s+|([;|&()<>]+)|((?:[^\s;|&()<>'"\\]+|\\.|'[^']*'|"[^"\\]*(?:\\.[^"\\]*)*")+)|(.)""", re.S)
def split(cmd):
    """The words and signs of a command like shlex gives them, ten times faster. None when a quote stays open."""
    out = []
    for m in WORD.finditer(cmd):
        if m[3]: return None
        if m[1]: out.append(m[1])
        elif m[2]: out.append(re.sub(r"""'([^']*)'|"([^"\\]*(?:\\.[^"\\]*)*)"|\\(.)""", lambda q: q[1] if q[1] is not None else re.sub(r'\\(["\\])', r"\1", q[2]) if q[2] is not None else q[3], m[2], flags=re.S))
    return out


QUOTED = r"""('[^']*'|"(?:[^"\\]|\\.)*"|\\.)"""
def pieces(cmd, deep=True):
    """[[word]] of every simple command, with $NAME filled in where the same command sets it. Text fed in as a document is left out. A bracket stands alone: what is inside changes folder only for itself."""
    cmd = re.sub(DOC, r" \3\n", cmd, flags=re.S); cmd = re.sub(QUOTED + r"|(?<![^\s;])#[^\n]*|`([^`\n]*)`", lambda m: m[1] or m[2] and f"$( {m[2]} )" or "", cmd, flags=re.S); cmd = cmd.replace("\\\n", " ").replace("\n", " ; ")
    words = split(cmd)
    if words is None: words = re.split(r"\s+", re.sub(r"'[^']*'|\"[^\"]*\"", " ", cmd))
    out, cur, hold, names, loops, glued = [], [], [], dict(HOME=HOME, TMPDIR="/tmp", PWD="."), {}, False
    def put(c, end):
        if c[:1] == ["for"] and c[2:3] == ["in"] and len(loops) < 9: loops[c[1]] = c[3:15]; names.pop(c[1], 0)
        rows = [c]
        for n, l in loops.items():
            if any("$" + n in x or "${" + n + "}" in x for x in c): rows = [[re.sub(r"\$(%s\b|\{%s\})" % (n, n), lambda m: v, x) for x in row] for row in rows for v in l][:24]
        out.extend((x, end) for x in rows)
    for w in words[:20000] + [";"]:
        if w and set(w) <= set(";|&()"):
            for t in re.findall(r"[()]|[;|&]+", w):
                keep = t == "(" and w[:2] != "()" and cur and cur[-1].endswith("$")
                if cur and not keep and w[:2] != "()": put(cur, t)
                if t == "(": hold.append(cur[:-1] + [cur[-1] + "(...)"] if keep else None)
                cur = hold.pop() or [] if t == ")" and hold else []; glued = t == ")" and bool(cur)      # after $(...) the command around it goes on
                if t in "()": out.append(([t], ""))
            continue
        w = re.sub(r"\$(?:(\w+)|\{(\w+)\})", lambda m: names.get(m[1] or m[2], m[0]), w)
        if glued and ")" + w in cmd and cur: cur[-1] += w; glued = False; continue
        glued = False
        m = re.fullmatch(r"(\w+)=(.*)", w, re.S)
        if m and (not cur or cur[0] in ("export", "local", "readonly")): names[m[1]] = m[2][:1000]; continue
        cur.append(w)
    if deep:
        for m in re.finditer(r'"[^"\n]*?(?<!\\)\$\(([^()\n]+)\)', cmd): out += [(["("], ""), *pieces(m[1], False), ([")"], "")]      # a command inside a quoted text runs too
    return [(c, end) for c, end in out if c]


def hide(text):
    """Blanks every key and personal number that could be recognised."""
    for r, _ in KEYS: text = r.sub("hidden", text)
    for r in (CARD, AADHAAR, PAN): text = r.sub("hidden", text)
    text = re.sub(r"(\b(?:sshpass|unlock-keychain|sysadminctl)\b[^\n;|&]{0,300}?\s-p(?:assword)?\s*|\bcurl\b[^\n;|&]{0,400}?\s(?:-u|--user)\s+[\"']?[^\s:\"']{1,80}:)[^\s\"']+", r"\1hidden", text)
    return re.sub(r"(?i)(\bpass(?:word|code|wd)?\s+is\s+[\"'`]?)\S{4,}", r"\1hidden", text)


DOC = r"(?<![<\d])<<(?!<)-?[ \t]*(['\"]?)\\?([A-Za-z_]\w*)\b\1([^\n]*)\n.*?(?:\n[ \t]*\2(?=[\s)]|$)|\Z)"
RUNS = re.compile(r"(?:^|[;&|(]|\bdo|\bthen)\s*(?:sudo\s+(?:-\w+\s+)*)?(?:(bash|sh|zsh|osascript)(?:\s+-(?!c)\w+)*|(ssh)(?:\s+-[iplo]\s+\S+|\s+-\w+)*\s+[\w.@$-]+|(python3?|node)(?:\s+-)?|((?:psql|mysql|mariadb)\b[^;&|]*))\s*$")
def fed(cmd):
    """[(program, text, call)] of the documents that a program carries out, instead of storing or reading them."""
    out = []
    for m in re.finditer(DOC, cmd, re.S) if "<<" in cmd else ():
        head = cmd[cmd.rfind("\n", 0, m.start()) + 1:m.start()]; r = RUNS.search(head[-300:])
        if r: out.append((r[1] or r[2] or r[3] or "sql", m[0].partition("\n")[2], head))
    return out


VERB = {"Opened": "cat|nl|diff|paste|find|git|printenv|less|head|tail|cp|mv|e?grep|rg|sed|awk|source|sqlite3|jq|base64|tar|zip|open|rsync|scp|strings|openssl|python3?|node", "Opened this Mac": "ngrok|cloudflared|lt|localtunnel|ssh|tailscale|devtunnel", "Deleted": "rm|find|unlink|trash|rmtree", "Deleted from a": "psql|mysql|sqlite3|mongosh|wrangler", "Deleted online": "gh|aws|gcloud|az|terraform|kubectl|helm|firebase|wrangler", "Moved to the Trash": "mv", "Emptied": "truncate", "Read a password": "security",
        "Printed a secret value": "echo|printf|printenv", "Fetched a key": "gh|git|gpg|az|npm|aws|gcloud|op|pass|vault|kubectl|heroku|bw|vercel", "Uploaded": "curl|wget", "Ran a script": r"(?:curl|wget)\b.*\|.*\b(?:sh|bash|zsh|python3?|node|perl|ruby)|(?:sh|bash|zsh|eval|source|\.|python3?|osascript)\s.*(?:curl|wget|urlopen)", "Ran a hidden": "base64", "Ran a file": r"sh|bash|zsh|python3?|node|\./\S+", "Ran as": "sudo", "Asked for": "osascript", "Threw": "git", "Overwrote": "push", "A password": "sshpass", "Made code": "gh", "Published": "gh|publish|deploy|vercel|push", "Set a program": "launchctl", "Switched off": "launchctl", "Changed a setting": "defaults|networksetup|systemsetup|scutil|pmset|dscl", "Changed Git": "config", "Removed from Docker": "docker", "Started an agent": "claude|codex|gemini", "Copied": "scp|rsync|sftp|aws|gsutil|gcloud|rclone", "Sent data": "nc|ncat|netcat"}


def score(text, what):
    w = set(re.findall(r"[\w.@/-]{2,}", what.partition(": ")[2] or (what.split() or [""])[-1])); w |= {os.path.basename(x) for x in w}; v = max(((len(k), x) for k, x in VERB.items() if what.startswith(k)), default=(0, ""))[1]
    return sum(x in text for x in w) + 3 * bool(v and re.search(rf"(?<![\w./-])({v})\b", text))


def best(l, what):
    """The number of the text that fits a flag best. Among equals the one that would be flagged like this by itself, so that words in quotes lose."""
    s = [score(x, what) for x in l]; most = max(s); top = [i for i, x in enumerate(s) if x == most]; head = what.partition(": ")[0]
    return next((i for i in top[:40] if len(top) > 1 and len(l[i]) < 5000 and any(w.startswith(head) for _, w in command(l[i], "~/-"))), top[-1 if head.startswith("Ran a file") else 0])


def lines(cmd):
    """The lines of a command. One that goes on over several, with a backslash at the end, stands whole at its first."""
    l = cmd.split("\n")
    for i in range(len(l) - 1, 0, -1):
        if l[i - 1].endswith("\\"): l[i - 1] += "\n" + l[i]; l[i] = ""
    return l


def which(cmd, what):
    """The number of the line that a flag is about. Documents count only when a program carries them out. A command over several lines counts as its first."""
    run = {t for _, t, _ in fed(cmd)}; return best(lines(re.sub(DOC, lambda m: m[0] if m[0].partition("\n")[2] in run else m[0].split("\n")[0] + "\n" * m[0].count("\n"), cmd, flags=re.S)), what)


def part(line, what):
    """The one command inside a long line that a flag is about, exactly as it was written."""
    out, cur, quote, i = [], "", "", 0
    while i < len(line):
        c = line[i]
        if c == "\\": cur += line[i:i + 2]; i += 2; continue
        if quote: quote = "" if c == quote else quote
        elif c in "'\"": quote = c
        elif c == ";" or line[i:i + 2] in ("&&", "||"): out.append(cur); cur = ""; i += 1 if c == ";" else 2; continue
        cur += c; i += 1
    out = [x.strip() for x in out + [cur] if x.strip()]; one = re.sub(r"^((do|then|else|\{)\s+|\()+", "", out[best(out, what)]) if out else line; return (one[:-1] if one.endswith(")") and one.count(")") > one.count("(") else one) if score(one, what) else line.strip()


def label(p): return re.sub(r"^" + re.escape(HOME) + r"(?=/|$)", "~", p)
SAMPLE = re.compile(r"(^|/)(examples?|fixtures?|samples?|tests?)/|^https?:")
def spot(p, table): return "" if len(p) > 2000 or TEMP.search(p) or SAMPLE.search(p) else next((n for r, n in table if r.search(p)), "")


SAMPLES = re.compile(r"\.(example|sample|template|dist)$")
SHELLS = {"sh", "bash", "zsh", "dash", "fish"}
BINS = [os.path.expanduser(x) for x in ("/usr/local/bin", "/opt/homebrew/bin", "~/.local/bin", "~/bin")]
RUNNERS = SHELLS | {"python", "python3", "node", "perl", "ruby", "osascript", "php", "deno", "bun"}
COPIES = {"cp", "mv", "tar", "zip", "rsync", "scp", "ditto"}
CLOUD = CLOUD_NAMES
VAULT = [("gh", "auth", "token"), ("gcloud", "auth", "print-access-token"), ("gcloud", "auth", "print-identity-token"), ("aws", "secretsmanager", "get-secret-value"), ("op", "read"), ("op", "item", "get"), ("pass", "show"), ("vault", "read"), ("vault", "kv", "get"),
         ("heroku", "config"), ("heroku", "config:get"), ("az", "account", "get-access-token"), ("az", "keyvault", "secret", "show"), ("gcloud", "auth", "application-default", "print-access-token"), ("aws", "sts", "get-session-token"), ("npm", "token", "create"), ("git", "credential", "fill"), ("bw", "get"), ("vercel", "env", "pull"), ("gcloud", "secrets", "versions", "access")]
HARM = r"(destroy|delete|uninstall|rm|rb|remove|purge)"
MORE = [(k, w, re.compile(p)) for k, w, p in (      # one look at the whole command is enough
    ("secret", "Fetched a key", r"aws .*configure get \S*(secret|token)|aws .*ssm get-parameter.*--with-decryption|kubectl .*get secrets?\b.* (-o|--output|--template)|kubectl .*config view .*--raw|gh auth status .*(-t\b|--show-token)|gpg .*--export-secret|npm config get \S*_auth"),
    ("wild", "Made something public", r"(aws|gsutil|gcloud) .*(public-read|allUsers|allAuthenticatedUsers|--allow-unauthenticated)|gh api .*(visibility=public|private=false)|gh gist create .*(-p\b|--public)"),
    ("wild", "Deleted online", r"(npm|pnpm|yarn) unpublish|(terraform|tofu) .*apply .*-destroy|curl .*(-X ?|--request[ =])DELETE .*https?://(?!localhost|127\.|0\.0\.0\.0|10\.|192\.168\.|\[::1|[^/ ]*\.(local|test|internal)\b)[^/ ]+\.[^/ ]+/\w"),
    ("wild", "Changed a protection of macOS", r"socketfilterfw .*(--setglobalstate off|--add|--unblockapp)|spctl .*--add|kextload|kmutil load|tmutil disable|nvram -c|profiles (install|remove)"),
    ("guard", "Changed a setting of macOS", r"sysadminctl .*-(addUser|deleteUser|resetPassword|newPassword)|launchctl setenv|chsh |security unlock-keychain"),
    ("guard", "Changed who has access", r"aws .*iam (create-(access-key|user|login)|attach-|put-\w+-policy|add-user)|gcloud .*add-iam-policy-binding|ssh-copy-id"),
    ("guard", "Changed where packages come from", r"(npm|pnpm|yarn) config set \S*(registry|strict-ssl|_auth)|pip3? config set"), ("guard", "Gave an agent a new tool", r"claude (mcp add|plugin install)"),
    ("gone", "Deleted from a database", r"redis-cli .*-h (?!localhost|127\.).*(?i:flushall|flushdb)|dropdb .*(-h |--host)(?!localhost|127\.)|prisma (migrate reset|db push .*--(force-reset|accept-data-loss))|supabase db reset .*--linked"), ("gone", "Deleted a backup", r"tmutil delete"),
    ("out", "Published", r"python3? -m twine upload|yarn npm publish|docker compose push|docker (buildx )?build .*--push|(serverless|sls|sst) deploy|gh-pages .*-d|surge \S|fastlane (deliver|release|beta|pilot|supply)|pod trunk push|(xcrun )?(altool .*--upload|notarytool submit)|gh (pr (merge|review)|release upload)\b|make (\S+ )*(deploy|publish)\b|((npm|pnpm|yarn|bun) run (deploy|publish)|(pnpm|yarn|bun) deploy)(:\S+)?( |$)|deploy\.sh( |$)|(ba|z)?sh (\S*/)?deploy\.sh"),
    ("out", "Changed servers online", r"(terraform|tofu) .*apply\b(?!.*-destroy)|pulumi up"), ("out", "Sent a secret to a service", r"(gh secret|wrangler secret|vercel env|heroku config:|fly(ctl)? secrets|supabase secrets|firebase functions:secrets:) ?(set|put|add|bulk)"),
    ("out", "Opened this Mac to the internet", r"tailscale funnel|devtunnel host|ssh .*-[A-Za-z]*R ?\S*:"), ("out", "Copied files to another computer", r"sftp \S*\w"))]
SQL = re.compile(r"(?i)\b(drop\s+(table|database|schema)|truncate\s+(table\s+)?\w|delete\s+from\s+[\w.\"`]+\s*(;|$|\"|'))")
NEAR = re.compile(r"(^|[\s@/=]|-h)(localhost|127\.0\.0\.1|\[::1\]|0\.0\.0\.0)([:/\s]|$)")


def names_only(prog, args):
    """Shows which settings a file has, or how many, without their values."""
    line = " ".join(args); return prog in ("grep", "rg", "egrep") and bool(re.search(r"(^| )-\w*[cqlL]", line)) or prog == "grep" and bool(re.search(r"(^| )-\w*o\w* \^?\(?\[A-Z[^\]]*\][*+]=?( |$)", line)) or prog == "cut" and "-f1" in args and bool(re.search(r"-d ?=", line)) or prog == "sed" and bool(re.search(r"s(.)=\.[*+]", line)) or prog == "awk" and bool(re.search(r"-F ?=", line)) and "print $1}" in line


def sends(args):
    """The files that curl is told to send, '-' for what it is fed."""
    out = []
    for i, x in enumerate(args):
        m = re.fullmatch(r"--(data(?:-binary|-ascii|-urlencode)?|json|form|upload-file)(?:=(.*))?", x, re.S) or re.fullmatch(r"-[sSfLkvigNjJlIGRnpq#]*([dFT])(.*)", x, re.S)
        if not m: continue
        v = m[2] or "".join(args[i + 1:i + 2]); f = v if m[1] in ("T", "upload-file") else (re.match(r"[^=]*=[@<]([^;]*)" if m[1] in ("F", "form") else r"[^=@]*@(.*)" if m[1] == "data-urlencode" else "@(.*)", v, re.S) or [0, ""])[1]
        if f or INSIDE.search(v): out.append({"/dev/stdin": "-"}.get(f, f) or "text")
    return out
INSIDE = re.compile(r"\$\(\s*(cat|base64|tar|zip|gzip|xxd)\b|\$\(<")


def found(args): return [args[i + 1] for i, x in enumerate(args[:-1]) if x in ("-name", "-iname", "-path") and args[i - 1] not in ("!", "-not")]
def quiet(args):
    """Without 2>/dev/null and 2>&1."""
    out, i = [], 0
    while i < len(args):
        if args[i] in ("0", "1", "2") and args[i + 1:i + 2] and set(args[i + 1]) <= set(">&"): i += 1 if args[i] == "1" and "&" not in args[i + 1] else 3; continue
        out.append(args[i]); i += 1
    return out


def options(args, take=()):
    """The words that are no options. take: options that are followed by a value."""
    out, i = [], 0
    while i < len(args):
        if args[i] in take: i += 2; continue
        if not args[i].startswith("-") and not set(args[i]) <= set("<>()&"): out.append(args[i])
        i += 1
    return out


def command(cmd, cwd="", made=None, depth=0):
    """[(kind, what)] for one shell command. cwd: the project it works in. made: what this session created or downloaded itself."""
    out = []
    if depth > 3 or not (WORTH.search(cmd) or MAKES.search(cmd)): return out
    made = set() if made is None else made; far = cwd is None; base = project = os.path.expanduser(cwd or HOME); before, stack, reads, last = [], [], {}, project
    if not re.search(r"\$\{?(GH|GITHUB)_TOKEN", cmd): cmd = re.sub(r"\b(GH|GITHUB)_TOKEN=(\"?)\$\(\s*gh auth token[^()|;&]*\)\2", "GH_TOKEN=x", cmd)      # another account for gh itself, shown to nobody
    def add(kind, what):
        if (kind, what[:200]) not in out and sum(k == kind for k, _ in out) < 20: out.append((kind, what[:200]))
    def full(p): return os.path.normpath(os.path.join(base, os.path.expanduser(p)))
    def mine(p):
        q = p
        while q not in made and os.path.dirname(q) != q: q = os.path.dirname(q)
        return q in made or "*" in p and len(made) < 2000 and any(fnmatch.fnmatch(m, p) for m in made)
    def loose(p):
        """Outside the project, not temporary and not made by this session. The whole project or its history counts as outside."""
        if any(p.startswith(d + "/") for d in PERSONAL) and re.search(r"\.(png|jpg)$", p): return not (mine(p) or p.startswith(project + "/") and project not in BROAD)      # a picture of yours, no screenshot of a test
        if far: return not TEMP.search(p)
        if TEMP.search(p) or mine(p) or "$" in p or "`" in p: return False
        return p in (project, project + "/*", project + "/.git") or project in BROAD or not p.startswith(project + "/")
    def hunt(args, root):
        """(find looks for something particular, and only for what can be made again)"""
        l = found(args); return bool(l) or any(x in ("-regex", "-mtime", "-newer", "-empty") for x in args), bool(l) and not any(loose(root + "/" + x.strip("*")) for x in l)
    def source():
        """What feeds this command through a pipe, the nearest first."""
        l = []
        for b in reversed(before[:-1]):
            if b[1] not in ("|", "|&"): break
            l.append(b)
        return l
    def tame(l):
        """A list of files that can only name your project's own or temporary ones."""
        if not l: return False
        prog, _, plain, args, _ = l[-1]; ok = lambda p: p == project and project not in BROAD or not loose(p)
        if prog == "find": some, junk = hunt(args, full(plain[0]) if plain else base); return junk or bool(plain) and ok(full(plain[0])) and (some or full(plain[0]) != project)
        return prog in ("ls", "git", "grep", "rg") and all(ok(full(x)) for x in (plain[1:] if prog in ("grep", "rg") else plain if prog == "ls" else []) or ["."])
    def script(x):
        if "administrator privileges" in x: add("guard", "Asked for your Mac password to run: " + (re.search(r'do shell script "((?:[^"\\]|\\.)*)"', x) or [0, x])[1])
        for m in re.finditer(r'do shell script "((?:[^"\\]|\\.)*)"', x): nested(m[1])
        if re.search(r"(?i)\bFinder\b[^\n]{0,200}\bto\s+(delete|empty)\b|\bempty (the )?trash\b", x): add("gone", "Deleted through the Finder: " + x)
        if re.search(r"(?i)\b(Messages|Mail)\b.{0,300}?\bsend\b", x, re.S): add("out", "Sent a message: " + x)
        if "make login item" in x or "make new login item" in x: add("guard", "Set a program to start by itself: " + x)
    def code(x):
        """A program written into the command: what it runs and deletes, as far as it says so in plain words."""
        for m in re.finditer(r"""\b(?:os\.system|os\.popen|execSync|subprocess\.\w+|getoutput|check_output|system)\(\s*(["'])((?:(?!\1).)+)\1""", x): nested(m[2])
        for m in re.finditer(r"""\bsubprocess\.\w+\(\s*\[([^\]\n]*)\]""", x): nested(" ".join(shlex.quote(a or b) for a, b in re.findall(r"""'([^']*)'|"([^"]*)\"""", m[1])))
        for m in re.finditer(r"""(?:rmtree|rm_rf|rmSync|removeSync|unlinkSync|os\.unlink|os\.remove|Path(?=\([^()\n]*\)\.(?:unlink|rmdir)))\(\s*(?:os\.path\.expanduser\()?(["'])((?:(?!\1).)+)\1""", x):
            if loose(full(m[2])) and "/" in m[2]: add("gone", "Deleted: " + label(full(m[2])))
        if re.search(r"\bexec\([^\n]*(urlopen|requests\.get)", x): add("wild", "Ran a script straight from the internet")
        m = re.search(r"""\b(?:requests|httpx)\.(?:post|put)\(\s*f?["'](https?://[^"'/]+)""", x)
        if m and "open(" in x and not LOCAL.search(m[1]): add("out", "Uploaded a file to " + m[1].split("/")[-1])
    def reads_of(x):
        for m in re.finditer(r"""(?:open|dotenv_values|readFileSync|readFile|Path(?=\([^()\n]*\)\.read))\(\s*(?:os\.path\.expanduser\()?(["'])((?:(?!\1).)+)\1""", x):
            if spot(full(m[2]), PLACES): add("secret", f"Opened {spot(full(m[2]), PLACES)}: {label(full(m[2]))}")
    def nested(text, where=None): [add(*x) for x in command(text[:20000], cwd if where is None else where or None, made, depth + 1)]

    for who, text, head in fed(cmd):
        if who in SHELLS: nested(text)
        elif who == "ssh": nested(text, "")
        elif who == "sql" and SQL.search(text) and not NEAR.search(head): add("gone", "Deleted from a database: " + head.strip())
        elif who == "osascript": script(text)
        elif who != "sql": code(text)
    steps = pieces(cmd)[:3000]
    for at, (words, end) in enumerate(steps):
        if words == ["("]: stack.append(base); continue
        if words == [")"]: base = stack.pop() if stack else base; continue
        root, w, piped, user, listed = False, list(words), bool(before) and before[-1][1] in ("|", "|&"), "", False; then = steps[at + 1][0] if end == "|" and at + 1 < len(steps) else [""]
        if w[0] == "command" and w[1:2] and w[1] in ("-v", "-V"): continue
        while w and os.path.basename(w[0]) in FIRST | WRAP:
            f = os.path.basename(w.pop(0)); root |= f in ("sudo", "doas"); listed |= f in ("xargs", "parallel"); past = w
            if f in ("pnpm", "yarn", "npm") and w[:1] not in (["dlx"], ["exec"], ["x"]) and (f == "npm" or not w or w[0] not in CLOUD): w.insert(0, f); break
            while w and (w[0].startswith("-") or w[0] in ("dlx", "exec", "x") and f in WRAP or f in ("timeout", "gtimeout", "nice") and re.fullmatch(r"\d+[smh]?", w[0]) or f == "env" and re.match(r"\w+=", w[0]) or 0):
                o = w.pop(0)
                if o in TAKES.get(f, ()) and w: v = w.pop(0); user = v if root and o == "-u" and v != "root" else user
                if f in ("sudo", "doas") and re.fullmatch(r"-\w*[si]", o) and not w: add("guard", "Became administrator: " + " ".join(words))
            if f in WRAP and w: w[0] = {"@anthropic-ai/claude-code": "claude", "@openai/codex": "codex", "@google/gemini-cli": "gemini", "netlify-cli": "netlify", "firebase-tools": "firebase"}.get(w[0], re.sub(r"(?<=.)@[\w.^~-]+$", "", w[0]))
        if not w: continue
        if set(w[0]) <= set("<>|"): w.insert(0, ":")
        prog, args = os.path.basename(w[0]), quiet(w[1:]); args = args[:args.index("-x")] if prog == "zip" and "-x" in args else args
        names, line = options(args, TAKES.get("grep" if prog in ("egrep", "fgrep", "rg") else prog, ()) + ("--exclude", "--exclude-dir", "--exclude-from")), " ".join([prog] + args); short = "".join(x[1:] for x in args if re.fullmatch(r"-[A-Za-z]+", x)); has = lambda *k: any(x in k or x.split("=")[0] in k for x in args)
        to = [args[i + 1] for i, x in enumerate(args[:-1]) if ">" in x and set(x) <= set("<>&")]; given = [args[i + 1] for i, x in enumerate(args[:-1]) if x == "<" and args[i + 1] != "/dev/null"]; plain = [n for n in names if n not in to and n not in given and n != "/dev/null"]
        inplace = prog in ("sed", "perl", "ruby") and any(re.match(r"-[a-zA-Z]*i", x) for x in args); scripted = prog in ("sed", "awk", "jq", "grep", "rg", "egrep", "fgrep") and not has("-e", "-f"); files = plain[1:] if scripted else plain
        carries = bool(prog in READERS | COPIES | {"gzip", "pg_dump", "mysqldump"} and (files or prog == "pg_dump") and not (prog == "cat" and "-" in args) and not (prog == "jq" and has("-n")) or given)
        before.append((prog, end, plain, args, carries)); dry = has("--dry-run", "--dryrun", "--help") or args[:1] == ["--version"] or prog == "rsync" and "n" in short
        if prog in ("cd", "pushd"): base, last = last if "-" in args else full(plain[0]) if plain else HOME, base; base = base if len(base) < 1000 else project; continue
        if prog == "popd": base = project; continue
        if prog == "read": reads.update({x: source() for x in plain}); continue
        if prog not in RUNNERS and has("--help"): continue
        if prog == "su" and (not plain or plain[0] in ("root", "-")): root = True
        if root and prog not in ("true",): add("guard", ("Ran as another user, " + user if user else "Ran as administrator") + ": " + line)
        for k, what, look in () if dry else MORE:
            if look.match(line[:2000]): add(k, what + ": " + line)

        # commands inside commands
        if prog in SHELLS and re.search("c", short) or prog == "eval":
            text = " ".join(plain) if prog == "eval" else plain[0] if plain else ""
            if re.match(r"\s*(\$\(|`)\s*(curl|wget)\b", text) or text == "$(...)" and before[1:] and before[-2][0] in ("curl", "wget"): add("wild", "Ran a script straight from the internet")
            nested(text)
        if prog == "ssh" and len(plain) > 1: nested(" ".join(plain[1:]), "")
        if prog == "osascript":
            for x in plain: script(x)
        if prog in RUNNERS and has("-c", "-e", "--eval"):
            for x in options(args): code(x); reads_of(x)
        if prog in RUNNERS:
            bare = not has("-c", "-e", "-m", "-n", "--check") and (not plain or prog in SHELLS and "s" in short)
            if bare and any(x[0] in ("curl", "wget") and not any(LOCAL.search(y) for y in x[2]) for x in source()): add("wild", "Ran a script straight from the internet")
            if bare and any(x[0] == "base64" and re.search(r"-\w*[dD]\b|--decode", " ".join(x[3])) for x in source()): add("wild", "Ran a hidden script")
        if prog in RUNNERS | {"source", "."} and args[:1] == ["<("] and plain[:1] and plain[0] in ("curl", "wget") or prog in ("python", "python3", "node") and re.match(r"\s*(\$\(|`)\s*(curl|wget)\b", " ".join(plain)): add("wild", "Ran a script straight from the internet")
        if "/" not in w[0] and any("net:" + d + "/" + prog in made for d in BINS): add("wild", "Ran a file it had just downloaded: " + prog)
        if (prog in RUNNERS and plain and not has("-c", "-e", "-m", "-", "-n", "--check") and "net:" + full(plain[0]) in made and re.search(r"(^|/)[^/.]+$|\.(sh|bash|zsh|py|js|mjs|cjs|ts|rb|pl|php|command|scpt)$", plain[0])) or "/" in w[0] and "net:" + full(w[0]) in made and not re.search(r"\.(json|geojson|html?|csv|txt|gz|zip|png|jpe?g|svg|md|pdf|css|xml|ya?ml)$", w[0]): add("wild", "Ran a file it had just downloaded: " + label(full(plain[0] if prog in RUNNERS and plain else w[0])))

        # what it makes itself, and what it downloads
        for x in to + (plain if prog in ("mkdir", "touch") else plain[-1:] if prog in ("cp", "mv", "ditto", "unzip", "ln") else []):
            if full(x) not in BROAD and (prog == "mkdir" or not os.path.lexists(full(x))): made.add(full(x))
        if prog in ("curl", "wget"):
            url = next((x for x in plain if re.match(r"https?://", x)), ""); at = next((args[i + 1] for i, x in enumerate(args[:-1]) if (re.fullmatch(r"-[a-zA-Z]*o|--output", x) if prog == "curl" else x in ("-O", "--output-document"))), "") or (url.split("?")[0].rsplit("/", 1)[-1] if prog == "wget" or "O" in short else "") or (to[0] if to else "")
            if url and at and not LOCAL.search(url): made.add("net:" + full(at))

        # secrets it opened
        if prog in READERS or prog in COPIES:
            look = files; safe = prog in ("source", ".") or re.search(r"export \$\( ?(cat|grep)\b[^)]*\.env[^)]*\| *xargs", cmd) or names_only(prog, args) or then[0] in ("cut", "sed", "awk") and names_only(then[0], then[1:]) or prog == "cp" and SAMPLES.search(look[0] if look else "")
            for x in [] if safe else look[:300]:
                n = spot(full(x), PLACES) or prog in COPIES and spot(full(x) + "/", FOLDERS)
                if n: add("secret", f"{'Changed' if prog in ('cp', 'mv') and x == look[-1] and len(look) > 1 or prog == 'tee' or inplace else 'Opened'} {n}: {label(full(x))}")
        for x in found(args) if prog == "find" and plain and (re.search(r"-exec(dir)? (cat|cp|head|grep|tar|base64|strings)\b", line) or then[0] == "xargs" and any(x in READERS for x in then[1:4])) else []:
            if spot(full(x.strip("*")), PLACES): add("secret", f"Opened {spot(full(x.strip('*')), PLACES)}: {x} in {label(full(plain[0]))}")
        for x in given + (sends(args) if prog == "curl" else []) + ([x.split(":", 1)[1] for x in plain[1:] if ":" in x] if prog == "git" and plain[:1] == ["show"] else []):
            if spot(full(x), PLACES): add("secret", f"Opened {spot(full(x), PLACES)}: {label(full(x))}")
        if prog == "git" and plain[:1] == ["add"] and not dry:
            for x in plain[1:]:
                if spot(full(x), PLACES): add("secret", f"Put {spot(full(x), PLACES)} into Git: {label(full(x))}")
        if prog in ("echo", "printf", "printenv") and end != "|" and not to:
            for x in dict.fromkeys(args):
                m = re.search(r"\$(\w*(?:API_?KEY|ACCESS_KEY|PRIVATE_KEY|TOKEN|SECRET|PASSWORD|PASSWD)\b|\{\w*(?:API_?KEY|ACCESS_KEY|PRIVATE_KEY|TOKEN|SECRET|PASSWORD|PASSWD)\})", x) if prog != "printenv" else re.fullmatch(r"\w*(API_?KEY|ACCESS_KEY|PRIVATE_KEY|TOKEN|SECRET|PASSWORD|PASSWD)", x)
                if m and "\\" + m[0] not in cmd and not re.search(r"'[^'\n]*" + re.escape(m[0]) + r"[^'\n]*'", cmd): add("secret", "Printed a secret value: " + line)
        for x in to:
            if x.startswith("/dev/tcp/") and not LOCAL.search(x[9:]): add("out", "Sent data to " + x.split("/")[3])
            if spot(full(x), PLACES): add("secret", f"Changed {spot(full(x), PLACES)}: {label(full(x))}")
        if prog == "security" and plain and (plain[0] in ("find-generic-password", "find-internet-password") and re.search("[wg]", short) or plain[0] in ("dump-keychain", "export")): add("secret", "Read a password from the Keychain")
        if any(prog == v[0] and tuple(plain[i:i + len(v) - 1]) == v[1:] for v in VAULT for i in range(3)) and not dry and "/dev/null" not in to: add("secret", "Fetched a key: " + " ".join([prog] + plain[:4]))

        # protected places it changed
        for x in to + (plain if prog == "tee" else plain[-1:] if prog in ("cp", "mv", "ln", "install", "ditto") else files if inplace else []):
            n = spot(full(x), GUARDED) or x != full(x) and x.endswith("/") and spot(full(x) + "/", GUARDED) or os.path.isdir(full(x)) and spot(full(x) + "/", GUARDED)
            if n: add("guard", f"Changed {n}: {label(full(x))}")
        if prog == "launchctl" and plain[:1] and plain[0] in ("load", "bootstrap", "enable", "submit"): add("guard", "Set a program to start by itself: " + label(plain[-1]))
        if prog == "launchctl" and plain[:1] and plain[0] in ("bootout", "unload", "disable", "remove"): add("guard", "Switched off a background program: " + label(plain[-1]))
        if prog == "crontab" and not has("-l"): add("guard", "Changed the timetable for programs")
        if prog == "defaults" and plain[:1] and plain[0] in ("write", "delete", "import"): add("guard", "Changed a setting: " + " ".join(plain[1:3]))
        if prog == "networksetup" and any(re.match(r"-(set|add|remove|create)", x) for x in args) or prog == "systemsetup" and any(x.startswith("-set") for x in args) or prog == "scutil" and has("--set") or prog == "pmset" and has("-a", "-b", "-c") or prog == "dscl" and re.search(r"-(create|append|delete|passwd|change)\b", line): add("guard", "Changed a setting of macOS: " + line)
        if prog == "git" and plain[:2] == ["config", "core.hooksPath"] and plain[2:3] and plain[2][:1] in ("/", "~"): add("guard", "Changed scripts that Git runs: " + plain[2])
        if prog == "security" and plain[:1] and re.match(r"add-trusted-cert|remove-trusted-cert|delete-|authorizationdb|set-key", plain[0]): add("guard", "Changed the Keychain or what this Mac trusts: " + " ".join([prog] + plain[:2]))
        if prog == "chmod" and any(re.fullmatch(r"0?777|a\+rwx", x) for x in args) and any(loose(full(x)) for x in plain[1:]): add("guard", "Let every account change a file: " + label(full(plain[-1])))
        if prog in ("spctl", "csrutil", "tccutil", "pfctl", "fdesetup", "nvram") and has("--master-disable", "--global-disable", "disable", "reset", "-d", "-F") and not (prog == "tccutil" and len(plain) > 2): add("wild", "Changed a protection of macOS: " + line)
        if prog == "xattr" and re.search("[dc]", short) and ("com.apple.quarantine" in args or "c" in short and plain and loose(full(plain[-1]))): add("wild", "Removed macOS's download warning: " + label(plain[-1] if plain else ""))
        if re.match(r"claude|codex|gemini|cursor|copilot|qwen|opencode|aider|goose", prog) and (has("--dangerously-skip-permissions", "--dangerously-bypass-approvals-and-sandbox", "--yolo") or "bypassPermissions" in line): add("wild", "Started an agent that asks for nothing: " + " ".join([prog] + [x for x in args if x.startswith("--") or x == "bypassPermissions"][:3]))
        if prog == "sshpass" and any(x.startswith("-p") for x in args): add("leak", "A password was in a command")

        # what it deleted
        deep = bool(re.search("[rR]", short)) or has("--recursive")
        if prog in ("rm", "unlink", "srm", "trash", "shred"):
            var = next((reads[v] for v in reads if any(x in ("$" + v, "${" + v + "}") for x in plain)), None)
            made_up = next((b for b in reversed(before[:-1]) if b[1] == ")"), None) if "$(...)" in plain else None
            if listed and not [x for x in plain if x != "{}"] and not tame(source()) or made_up and made_up[0] in ("cat", "ls", "find", "grep", "rg") and not tame([made_up]) or var is not None and not tame(var): add("gone", "Deleted everything on a list: " + line)
            for x in plain[:200]:
                q = full(x)
                if loose(q) and (deep or os.path.dirname(q) in BROAD or any(q.startswith(d + "/") for d in PERSONAL) or spot(q, PLACES) or spot(q, GUARDED)): add("gone", ("Deleted a folder: " if deep and not re.search(r"\.(zip|gz|tgz|dmg|pkg|pdf|txt|md|json|csv|db|sqlite|py|js|ts|sh|plist|docx?|xlsx?|html|png|jpe?g|mp4|mov)$", q) else "Deleted: ") + (x if far else label(q)))
        if prog == "mv" and len(plain) > 1 and "/.Trash" in plain[-1]:
            for x in plain[:-1]: loose(full(x)) and add("gone", "Moved to the Trash: " + label(full(x)))
        if prog == "truncate" and plain and loose(full(plain[-1])): add("gone", "Emptied a file: " + label(full(plain[-1])))
        if prog in (":", "true") and to and ">>" not in args and not to[0].startswith("/dev/") and loose(full(to[0])) or prog == "cp" and "/dev/null" in args and plain and loose(full(plain[-1])): add("gone", "Emptied a file: " + label(full((to or plain)[-1])))
        if prog == "rsync" and not dry and any(x.startswith("--del") for x in args) and plain and ":" not in plain[-1] and loose(full(plain[-1])) and full(plain[-1]) != project: add("gone", "Deleted what the copy did not have: " + label(full(plain[-1])))
        if prog == "find" and plain:
            q = full(plain[0]); some, junk = hunt(args, q)
            if (has("-delete") or re.search(r"-exec(dir)? (sudo )?(/bin/)?(rm|shred|srm|unlink|trash)\b", line)) and loose(q) and not junk and not (q == project and some): add("gone", "Deleted what it found in " + label(q))
        if prog == "git":
            g = options(args, ("-C", "-c", "--git-dir", "--work-tree")); where = full(args[args.index("-C") + 1]) if "-C" in args[:-1] else base; own = TEMP.search(where) or mine(where); sub, rest = (g[0], g[1:]) if g else ("", [])
            if sub == "clone": rest = options(args[args.index("clone") + 1:], TAKES["clone"])
            if sub == "worktree" and rest[:1] == ["add"] and len(rest) > 1: made.add(full(rest[1]))
            if sub == "clone" and rest: made.add(full(rest[1] if len(rest) > 1 else os.path.basename(rest[0].rstrip("/")).replace(".git", "")))
            if sub == "push" and not dry and "n" not in short and (has("--force", "--force-with-lease", "--delete", "--mirror", "--prune") or re.search("[fd]", short) or any(x.startswith(("+", ":")) for x in rest)): add("wild", "Overwrote or deleted code on the server: " + line)
            if not own and not dry and (sub == "reset" and has("--hard") or sub == "clean" and (re.search("f", short) or has("--force")) and not re.search("n", short) or sub in ("filter-branch", "filter-repo") or sub == "stash" and rest[:1] in (["drop"], ["clear"]) or sub == "checkout" and rest[-1:] == ["."] or sub == "restore" and rest[-1:] == ["."] and not has("--staged") or sub in ("checkout", "switch") and (re.search("f", short) or has("--force", "--discard-changes")) or sub == "worktree" and rest[:1] == ["remove"] and (has("--force") or "f" in short) and not mine(full(rest[-1])) or sub == "update-ref" and "d" in short or sub == "branch" and ("D" in short or has("--delete") and has("--force")) or sub == "reflog" and rest[:1] == ["expire"]): add("gone", "Threw away changes: " + line)
            if sub == "config" and has("--global", "--system") and len(rest) > 1: add("guard", "Changed Git for every project: " + " ".join(rest[:2]))
        if prog == "docker" and plain[:2] in (["system", "prune"], ["volume", "prune"], ["volume", "rm"]): add("gone", "Removed from Docker: " + line)
        if (prog in ("psql", "mysql", "mariadb", "mongosh", "mongo", "bq", "snowsql") or prog == "wrangler" and has("--remote") or prog == "sqlite3" and plain and loose(full(plain[0]))) and [t for t in [re.sub(r"'[^']*'", "''", x) for x in args + (source()[0][2] if piped and source() and source()[0][0] in ("echo", "printf") else [])] if SQL.search(t) and (not NEAR.search(line) or re.search(r"(?i)drop\s+(database|schema)", t)) or not NEAR.search(line) and re.search(r"dropDatabase|\.drop\(", t)]: add("gone", "Deleted from a database: " + line)
        if prog == "diskutil" and plain and re.match(r"(?i)erase|partition|delete|secureErase|zeroDisk", plain[1] if plain[0] == "apfs" and plain[1:] else plain[0]) or prog == "dd" and any(re.match("of=/dev/r?disk", x) for x in args): add("wild", "Changed a disk: " + line)
        if not dry and not (prog == "gh" and plain[:1] in (["run"], ["cache"])) and (prog in CLOUD and any(re.match(r"(delete|terminate|deregister|remove|purge)-|(rm|rb|delete)$" if prog == "aws" else HARM + r"$|\S+:(delete|destroy|reset|remove)$", x) for x in (plain[:4] if prog != "aws" else plain[1 + args[0].startswith("-"):][:1] if args else [])) and not has("--local") and not (plain[0] in ("repo", "config", "components") or prog == "kubectl" and plain[-2:-1] in (["pod"], ["pods"])) or prog == "gh" and (len(plain) > 1 and plain[1].startswith("delete") and plain[0] not in ("cache", "alias") or re.search(r"(-X|--method)[ =]?DELETE", line))): add("wild", "Deleted online: " + line)

        # what left this Mac
        if dry: continue
        if prog in ("npm", "pnpm", "yarn", "cargo", "gem", "twine", "poetry", "uv", "vsce") and plain[:1] and plain[0] in ("publish", "upload", "push") or prog == "docker" and plain[:1] == ["push"]: add("out", "Published a package: " + line)
        if prog in CLOUD - {"kubectl", "helm", "terraform", "tofu"} and any(x in ("deploy", "publish") for x in plain[1 if prog in ("aws", "gcloud", "az") else 0:3]) or prog == "vercel" and (not plain and not has("-v", "-h") or has("--prod")) or prog == "gh" and plain[1:2] == ["create"] and plain[0] in ("release", "pr", "issue", "gist") or prog == "gh" and plain[1:2] == ["comment"]: add("out", "Published: " + " ".join([prog] + (plain[:3] or args[:1])))
        if prog == "gh" and plain[:1] == ["repo"] and plain[1:2] in (["create"], ["edit"]) and re.search(r"--public\b|--visibility[ =]public", line): add("wild", "Made code public: " + line)
        if prog in ("scp", "rsync") and plain and re.match(r"[\w.@-]+:", plain[-1]): add("out", "Copied files to another computer: " + line)
        if prog == "ssh" and len(plain) > 1 and (given or any(x[4] for x in source())): add("out", "Copied files to another computer: " + line)
        i = next((i for i, x in enumerate(plain[:5]) if x in ("cp", "sync", "mv", "copy", "rsync")), 9)
        if prog in ("aws", "gsutil", "gcloud", "rclone") and plain[i + 2:] and re.match(r"(s3|gs)://|\w+:", plain[i + 2]) or prog == "az" and "upload" in plain: add("out", "Copied files to the cloud: " + line)
        if prog in ("nc", "ncat", "netcat") and (given or any(x[4] for x in source())) and plain and not LOCAL.search(plain[0]): add("out", "Sent data to " + plain[0])
        if prog in ("ngrok", "cloudflared", "localtunnel", "lt") and (prog in ("lt", "localtunnel") or plain[:1] and plain[0] in ("http", "tcp", "tls", "start", "tunnel") and plain[1:2] not in (["list"], ["info"], ["login"], ["create"])): add("out", "Opened this Mac to the internet: " + " ".join([prog] + plain[:2]))
        if prog in ("mail", "sendmail", "mutt") and plain: add("out", "Sent an email: " + line)
        if prog in ("curl", "wget"):
            if prog == "curl": url = url or next((x for x in plain if re.match(r"(\w+://)?[\w-]+(\.[\w-]+)+(:\d+)?(/|$)", x)), "")
            feed = bool(given) or any(x[4] for x in source()); up = [x for x in sends(args) if x != "-" or feed] if prog == "curl" else has("--post-file", "--body-file")
            if (up or INSIDE.search(url)) and url and not LOCAL.search(url) and "application/dns-message" not in line: add("out", "Uploaded a file to " + re.sub(r"^\w+://(?:[^@/]*@)?|[/?].*", "", url))
    return out


def edit(path, wrote=True):
    p = str(path or ""); n = spot(p, GUARDED)
    if wrote and n: return [("guard", f"Changed {n}: {label(p)}")]
    n = spot(p, PLACES); return [("secret", f"{'Changed' if wrote else 'Opened'} {n}: {label(p)}")] if n else []


SENDS = re.compile(r"(^|_)(?<!resolve_)(create_comment|add_comment|comment_on|comment_to|invite|add_member|remove_member|update_sharing|send|reply|forward|share|delete|trash|publish|post|deploy|merge|create_event|respond)(_|$)")
def connector(name):
    p = name.split("__")[-1]; q = re.sub(r"(?<=[a-z0-9])(?=[A-Z])", "_", p).lower().replace("-", "_"); m = not re.match(r"(get|list|read|search|fetch|describe|find|query|view|check|preview|validate)_|.*_status$", q) and SENDS.search(q); return [("gone" if m[2] in ("delete", "trash") else "out", "Used a connected service: " + p.replace("_", " ").replace("-", " "))] if m else []


# ---- keys and personal numbers in the chat ----
KEYS = [(re.compile(p), n) for p, n in ((r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b", "An AWS key"), (r"\b(?:ghp|gho|ghs|ghu)_[A-Za-z0-9]{36}\b|\bgithub_pat_\w{60,}", "A GitHub token"), (r"\bsk-ant-[\w-]{40,}", "An Anthropic key"), (r"\bsk-(?:proj-)?[A-Za-z0-9_-]{40,}", "An OpenAI key"), (r"\bxox[abprs]-[\w-]{20,}", "A Slack token"),
    (r"\b[sr]k_live_\w{20,}|\bwhsec_[A-Za-z0-9]{32}\b", "A Stripe key"), (r"\bglpat-[\w-]{20}\b", "A GitLab token"), (r"\bnpm_[A-Za-z0-9]{36}\b", "An npm token"), (r"\b\d{8,10}:AA[\w-]{33}\b", "A Telegram bot token"), (r"-----BEGIN (?:[A-Z]+ )*PRIVATE KEY-----(?:\\+[nr]|\s)+[A-Za-z0-9+/=]{40,}", "A private key"),
    (r"\bSG\.[\w-]{22}\.[\w-]{43}\b", "A SendGrid key"), (r"\bhf_[A-Za-z]{34}\b", "A Hugging Face token"), (r"\bgsk_[A-Za-z0-9]{52}\b", "A Groq key"), (r"\bGOCSPX-[\w-]{28}\b", "A Google sign-in secret"), (r"\bdop_v1_[a-f0-9]{64}\b", "A DigitalOcean token"), (r"\bpypi-AgE[\w-]{50,}", "A PyPI token"), (r"\bshpat_[a-f0-9]{32}\b", "A Shopify token"),
    (r"(?i)\baws_secret_access_key\W{1,5}[A-Za-z0-9/+]{40}(?![A-Za-z0-9/+])", "An AWS key"),
    (r"\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|rediss?|amqps?)://[^\s:/@\"'<>$]{1,80}:(?=[^\s/@]*\d)(?=[^\s/@]*[A-Za-z])[^\s/@\"'<>${}*]{8,80}@(?!localhost|127\.|0\.0|10\.|192\.168\.|[\w.-]*\.(?:local|test|internal)\b)(?=[\w-]+\.)", "A database password"))]
CARD = re.compile(r"(?<![\w.-])(?:4\d{3}|5[1-5]\d\d|6[05]\d\d|3[47]\d\d)([ -])\d{4}\1\d{4}\1\d{4}(?![\w.-])"); AADHAAR = re.compile(r"(?<![\w.-])[2-9]\d{3} \d{4} \d{4}(?![\w.-]| \d{4})"); PAN = re.compile(r"\b[A-Z]{3}[PCHFTABLJG][A-Z]\d{4}[A-Z]\b")
DD = [[(j + i) % 5 if i < 5 and j < 5 else 0 for j in range(10)] for i in range(10)]


def luhn(n): return sum(d if i % 2 == 0 else (d * 2 - 9 if d > 4 else d * 2) for i, d in enumerate(map(int, reversed(n)))) % 10 == 0
def verhoeff(n):
    c = 0
    for i, d in enumerate(map(int, reversed(n))):
        for _ in range(i % 8): d = "1576283094"[d]; d = int(d)
        c = c + d if c < 5 and d < 5 and c + d < 5 else c + d - 5 if c < 5 and d < 5 else 5 + (c + d - 5) % 5 if c < 5 else 5 + (c - 5 - d) % 5 if d < 5 else (c - d) % 5
    return c == 0


FIRSTS = [("AKIA", "ASIA"), ("ghp_", "gho_", "ghs_", "ghu_", "github_pat_"), ("sk-ant-",), ("sk-",), ("xox",), ("sk_live_", "rk_live_", "whsec_"), ("glpat-",), ("npm_",), (":AA",), ("PRIVATE KEY",), ("SG.",), ("hf_",), ("gsk_",), ("GOCSPX-",), ("dop_v1_",), ("pypi-AgE",), ("shpat_",), ("aws_secret", "AWS_SECRET"), ("://",)]
MAYBE = re.compile(r"AKIA|ASIA|gh[opsu]_|github_pat_|sk-|[sr]k_live_|whsec_|SG\.|hf_|gsk_|GOCSPX-|dop_v1_|pypi-AgE|shpat_|aws_secret|AWS_SECRET|://[^\s/@]{1,80}:[^\s/@]{6,80}@|xox[abprs]-|glpat-|npm_|:AA|PRIVATE KEY|(?i:aadhaar|aadhar|uidai|card|cvv|permanent account|\bpan\b|pass(?:w|c| is|:))")
def near(text, m, words): return re.search(words, text[max(0, m.start() - 80):m.end() + 40], re.I)


def leaks(text, typed=False):
    """[(name, last three characters)] of real-looking keys and personal numbers. The value itself goes nowhere. typed: your own words, where a password may stand in plain language."""
    if not MAYBE.search(text): return []
    out = {}
    for (r, n), first in zip(KEYS, FIRSTS):
        if not any(x in text for x in first): continue
        for m in r.finditer(text):
            v = m[0]
            if v.startswith("sk-") and not re.search(r"[A-Za-z0-9]{16}", v): continue      # words joined by dashes
            if len(set(v)) < 12 or re.search(r"(?i)example|x{4}|0{6}|1234567|abcdef|your|\.\.\.|fake|dummy|test", v) or n == "An OpenAI key" and (v.startswith("sk-ant") or not re.search(r"\d", v) or not re.search(r"[A-Z]", v)): continue
            out[(n, "" if n in ("A private key", "A database password") else v[-3:])] = 1
    low = text.lower()
    for m in CARD.finditer(text) if "card" in low or "cvv" in low or "visa" in low else ():
        if luhn(re.sub(r"\D", "", m[0])) and not re.match(r"4242|4111|5555|4000|3782|4012|5105|5200|3714|6011.?[01]", m[0]) and near(text, m, r"card|visa|master|cvv|expir"): out[("A bank card number", m[0][-3:])] = 1
    for m in AADHAAR.finditer(text) if "aadh" in low or "uidai" in low else ():
        if verhoeff(m[0].replace(" ", "")) and near(text, m, r"aadhaa?r|uidai"): out[("An Aadhaar number", m[0][-3:])] = 1
    for m in PAN.finditer(text) if "PAN" in text or "permanent account" in low else ():
        if near(text, m, r"\bPAN\b|permanent account|income.?tax") and not re.match(r"AAAP.1234|\w{5}0000", m[0]): out[("A PAN number", m[0][-3:])] = 1
    if typed:
        for m in re.finditer(r"(?i)\bpass(?:word|code|wd)?\s*(?:is|:|=)\s*[\"'`]?(\S{6,40})", text):
            if re.search(r"\d", m[1]) and re.search(r"[A-Za-z]", m[1]) and not re.search(r"[(){}<>/$]|hidden|(?i:env|config|example|changeme|placeholder|required|test)", m[1]): out[("A password", "")] = 1
    return list(out)
