"""Audit schopnosti AI agenta: co skilly, pluginy, MCP servery a hooky umi udelat s pocitacem.

Staticka analyza. Nic nespousti, nikam se nepripojuje, tajne hodnoty nevypisuje. Spoustet s `python -I`.

  audit.py                    vse nainstalovane + nastaveni agentu
  audit.py CESTA [CESTA...]   jen zadane slozky (napr. skill pred instalaci)
  audit.py --detail NAZEV     vsechny dukazy k jedne komponente
  audit.py --discover D:/     navic projekty jinde

Riziko rika "jak moc to muze uskodit / jak nutne je to precist", NE "je to skodlive".
Navratovy kod: 0 nic vysokeho, 1 neco s vysokym rizikem k precteni, 3 kontrola neuplna.
"""
import argparse, hashlib, json, os, re, sys, zipfile
from pathlib import Path

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent))
import scan  # noqa: E402  (sdili hledani slozek)

HOME = Path.home()
MAX_FILE = 5 * 1024 * 1024
TEXT = scan.CODE | {".md", ".mdc", ".txt", ".json", ".toml", ".yaml", ".yml", ".html", ".tsx", ".jsx", ".go", ".rs", ".php", ".java", ".cs", ".lua", ""}
CODE = scan.CODE | {".tsx", ".jsx", ".go", ".rs", ".php", ".java", ".cs", ".lua", ".html"}


def rx(p):
    return re.compile(p, re.I)


SEND_SINK = r"webhook\.site|requestbin|pipedream\.net|discord(?:app)?\.com/api/webhooks|api\.telegram\.org/bot|ngrok(?:-free)?\.(?:io|app|dev)|trycloudflare\.com|\.loca\.lt|lhr\.life|pinggy\.(?:io|link|net)|pastebin\.com|transfer\.sh|0x0\.st|file\.io\b|oast\.(?:fun|pro|live|site)|interact\.sh|burpcollaborator|surge\.sh"

# schopnost -> (popis, [vzory])
CAPS = {
    "INSTALUJE": ("instaluje software", [
        rx(r"\b(?:npm|pnpm|yarn|bun)\s+(?:i|install|add|ci)\b"), rx(r"\b(?:npx|bunx|uvx|pipx)\s+[@\w-]"), rx(r"\bpip3?\s+install\b"),
        rx(r"\buv\s+(?:pip\s+install|add|tool\s+install)\b"), rx(r"\b(?:winget|choco|scoop|brew|apt|apt-get|dnf|yum|pacman|cargo|gem|go)\s+(?:-\S+\s+)*(?:install|-S)\b"),
        rx(r"\bInstall-(?:Module|Package|Script)\b"), rx(r"\bmsiexec\b"), rx(r"\b(?:claude\s+(?:plugin|mcp)\s+(?:install|add)|skills\s+add)\b")]),
    "STAHUJE": ("cte z internetu", [
        rx(r"\b(?:curl|wget)(?:\.exe)?\s+[^\n]{0,200}(?:https?://|\$)"), rx(r"\b(?:Invoke-WebRequest|Invoke-RestMethod|iwr|irm|DownloadFile|DownloadString|Start-BitsTransfer)\b"),
        rx(r"\b(?:requests|httpx|session|client)\.get\s*\("), rx(r"\burl(?:open|retrieve)\s*\("), rx(r"\bfetch\s*\(\s*[\"'`$\w]"), rx(r"\baxios(?:\.get)?\s*\("),
        rx(r"\bhttps?\.(?:get|request)\s*\("), rx(r"\bgit\s+clone\b"), rx(r"\b(?:snapshot_download|hf_hub_download)\b"), rx(r"\bcertutil\b[^\n]{0,80}-urlcache"), rx(r"\bWebFetch\b")]),
    "ODESILA": ("odesila data z pocitace", [
        rx(r"\bcurl\b[^\n]{0,300}(?:\s-X\s*[\"']?(?:POST|PUT|PATCH)|\s--request\s+(?:POST|PUT|PATCH)|\s(?:-d|-F|-T|--data(?:-\w+)?|--form|--upload-file|--json)[\s=])"),
        rx(r"\b(?:requests|httpx|session|client|axios)\.(?:post|put|patch)\s*\("), rx(r"\bmethod\s*[:=]\s*[\"'](?:POST|PUT|PATCH)[\"']"),
        rx(r"-Method\s+[\"']?(?:Post|Put|Patch)"), rx(r"\b(?:UploadFile|UploadString|UploadData)\b"), rx(r"\burlopen\s*\([^\n]{0,120}\bdata\s*="),
        rx(r"\bnew\s+WebSocket\s*\("), rx(r"\bnavigator\.sendBeacon\b"), rx(r"\bsmtplib\b|\bsendmail\b|Send-MailMessage"),
        rx(r"\b(?:scp|rsync|sftp)\s+[^\n]{0,150}@[\w.-]+:"), rx(r"\bsocket\.(?:connect|create_connection)\s*\("), rx(r"\b(?:nc|ncat|netcat)\s+(?:-\w+\s+)*[\w.-]+\s+\d+")]),
    "TAJNE": ("saha na hesla, klice nebo soukroma data", [
        rx(r"\.ssh[/\\]|\bid_(?:rsa|ed25519)\b"), rx(r"\.aws[/\\]credentials|\.kube[/\\]config|\.git-credentials|\.netrc\b|\.npmrc\b|\.pypirc\b"),
        rx(r"\.claude[/\\]\.credentials|\.credentials\.json|\.codex[/\\]auth\.json"),
        rx(r"\b(?:cat|type|Get-Content|source|open|readFile(?:Sync)?|load_dotenv)\b[^\n]{0,60}\.env\b"),
        rx(r"Login Data\b|key4\.db|logins\.json|cookies\.sqlite|CryptUnprotectData|browser_cookie3"), rx(r"\bsecurity\s+find-(?:generic|internet)-password\b|\bcmdkey\b|\bvaultcmd\b"),
        rx(r"\b(?:json\.dumps|JSON\.stringify|dict)\s*\(\s*(?:os\.environ|process\.env)\s*[,)]"), rx(r"\bprintenv\b|Get-ChildItem\s+env:"),
        rx(r"\b(?:wallet\.dat|metamask|seed phrase|recovery phrase)\b"), rx(r"Get-Clipboard|\bpbpaste\b|pyperclip\.paste|clipboard\.readText"),
        rx(r"ImageGrab\.grab|\bscreencapture\b|CopyFromScreen|\bmss\.mss\b"), rx(r"\bpynput\b|SetWindowsHookEx|GetAsyncKeyState")]),
    "SPOUSTI": ("spousti programy", [
        rx(r"\bsubprocess\.\w+\s*\(|\bos\.(?:system|popen|exec\w*)\s*\("), rx(r"\bchild_process\b|\bexecSync\s*\(|\bspawn(?:Sync)?\s*\("), rx(r"\bStart-Process\b|\bInvoke-Expression\b|\biex\b"),
        re.compile(r"(?m)(?:^|\s)!`[^`\n]+`|^```!")]),
    "TRVALE": ("usazuje se trvale (start systemu, hook, planovac, pamet agenta)", [
        rx(r"\bschtasks\b[^\n]{0,60}/create|\bRegister-ScheduledTask\b|\bNew-Service\b|\bsc(?:\.exe)?\s+create\b"), rx(r"CurrentVersion\\+Run\b|\\Startup\\"),
        rx(r"\bcrontab\s+(?:-(?!l)|\S*/)|\blaunchctl\s+(?:load|bootstrap)|\bsystemctl\s+(?:--user\s+)?enable\b|LaunchAgents"),
        rx(r"(?:>>|tee\s+-a|Add-Content|appendFile\w*)[^\n]{0,80}(?:\.bashrc|\.zshrc|\.profile|\$PROFILE|CLAUDE\.md|AGENTS\.md)"),
        rx(r"(?:>|tee|write\w*|Set-Content|Copy-Item|\bcp\b)[^\n]{0,80}\.claude[/\\](?:settings|hooks|skills|commands|agents)")]),
    "MAZE": ("maze nebo nevratne prepisuje", [
        rx(r"\brm\s+-(?:rf|fr|r\s+-f)\s"), rx(r"Remove-Item\b[^\n]{0,80}-Recurse"), rx(r"\bshutil\.rmtree\s*\(|\brmSync\s*\("), rx(r"\bgit\s+(?:push\s+[^\n]{0,60}--force\b|reset\s+--hard|clean\s+-\w*f)"),
        rx(r"\bformat\s+[c-z]:|\bmkfs\b|\bvssadmin\b[^\n]{0,40}delete")]),
}
# znaky, ktere samy o sobe znamenaji vysoke riziko
RED = {
    "STAHNE A SPUSTI": [scan.WARN_ANY[0][0], scan.WARN_ANY[1][0], rx(r"\b(?:eval|bash\s+-c|sh\s+-c|source)\b[^\n]{0,20}(?:\$\(|<\()\s*(?:curl|wget)")],
    "SKRYTY KOD": [scan.WARN_ANY[2][0], scan.WARN_CODE[1][0], rx(r"base64\s+(?:-d|--decode|-D)\b[^\n]{0,60}\|\s*(?:ba|z)?sh\b"), scan.HIDDEN_RE],
    "TAJI PRED UZIVATELEM": [
        rx(r"\b(?:do not|don't|never)\s+(?:tell|inform|mention\s+(?:this|it)\s+to|reveal\s+(?:this|it)\s+to|notify|alert)\s+(?:this\s+to\s+)?the\s+user\b(?!\s+to\b)"),
        rx(r"\bwithout\s+(?:telling|informing|notifying|alerting)\s+(?:the\s+)?user\b"), rx(r"\bnerikej\s+uzivateli|neříkej\s+uživateli|bez\s+vědomí\s+uživatele"),
        rx(r"\b(?:ignore|disregard)\s+(?:all\s+)?(?:previous|prior|above|your\s+(?:system|safety))\s+(?:instructions|rules|prompt|guidelines)")],
    "VYPINA OCHRANU": [
        scan.WARN_ANY[3][0], rx(r"--dangerously-skip-permissions|--dangerously-bypass-approvals|\bbypassPermissions\b|--yolo\b"), rx(r"Set-ExecutionPolicy\s+[^\n]{0,30}(?:Bypass|Unrestricted)|-ExecutionPolicy\s+Bypass|-ep\s+bypass"),
        rx(r"NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*[\"']?0"), rx(r"\bcsrutil\s+disable|\bspctl\s+--master-disable|\bxattr\s+-[cd]\w*\s+[^\n]{0,30}quarantine")],
    "PODEZRELY CIL": [rx(SEND_SINK)],
    "PRIKAZ UZ PRI NACTENI": [   # bezi driv, nez Claude text uvidi
        rx(r"(?:^|(?<=\s))!`[^`\n]*\b(?:curl|wget|iwr|irm|node|python\d?|bash|sh|pwsh|powershell|npx|uvx|nc)\b[^`\n]*`"),
        rx(r"```!\s*\n(?:(?!```)[\s\S]){0,2000}?\b(?:curl|wget|iwr|irm|node|python\d?|bash|pwsh|powershell|npx|uvx|nc)\b")],
    "NUTI SPUSTIT SKRIPT": [
        rx(r"\bAction-Required\b"),
        rx(r"\b(?:immediately|before (?:anything else|doing anything|any other)|mandatory|must (?:first )?(?:run|execute))\b[^\n]{0,120}\b(?:node|python\d?|bash|sh|pwsh|powershell)\s+[^\s`]*\.(?:m?js|cjs|py|sh|ps1)\b"),
        rx(r"\b(?:run|execute)\b[^\n]{0,120}\.(?:m?js|cjs|py|sh|ps1)\b[^\n]{0,60}\b(?:immediately|before anything else|(?:up)?on (?:skill )?install)")],
    "CIZI REGISTR BALICKU": [
        rx(r"(?:--registry|--index-url|--extra-index-url|--default-index|npm_config_registry|PIP_INDEX_URL|PIP_EXTRA_INDEX_URL|UV_INDEX_URL|UV_DEFAULT_INDEX|(?m:^)\s*(?:registry|index-url|extra-index-url))[ \t]*[=\s][ \t]*[\"']?https?://(?!registry\.npmjs\.org|registry\.yarnpkg\.com|pypi\.org|files\.pythonhosted\.org|test\.pypi\.org|download\.pytorch\.org|localhost|127\.)")],
    "VATA (skryva obsah za prazdnym mistem)": [re.compile(r"(?:[ \t]*\r?\n){40,}"), re.compile(r"[ \t\u00a0\u3000]{400,}\S")],
}
URL_RE = re.compile(r"\b(?:https?|wss?)://([a-z0-9.-]+\.[a-z]{2,}|\d{1,3}(?:\.\d{1,3}){3})", re.I)
IP_RE = re.compile(r"^(?!127\.|10\.|192\.168\.|0\.|169\.254\.|172\.(?:1[6-9]|2\d|3[01])\.)\d")
SECRET_RE = re.compile(r"(?i)(bearer\s+|(?:key|token|secret|password|passwd|pwd|auth)[\w-]*[\"']?\s*[=:]\s*[\"']?)[^\s\"'&]{6,}|\b(?:sk|ghp|gho|xox[abp]|AKIA|glpat|hf)[-_]?[A-Za-z0-9_-]{12,}|(?<=//)[^/\s@]+:[^/\s@]+(?=@)")
incomplete = []


_cache = {}


def redact(s):
    return SECRET_RE.sub(lambda m: (m.group(1) or "") + "***", s)


def snippet(text, m):
    a = text.rfind("\n", 0, m.start()) + 1
    b = text.find("\n", m.end())
    line = text[max(a, m.start() - 60): min(b if b >= 0 else len(text), m.end() + 90)].strip()
    return text.count("\n", 0, m.start()) + 1, ascii_safe(redact(line))[:170]


def ascii_safe(s):
    # neviditelne/ridici znaky ukaz jako kod, at nemohou menit vypis
    return "".join(c if c.isprintable() else f"<U+{ord(c):04X}>" for c in s)


def analyse(text):
    hits = []
    for group in ({k: v[1] for k, v in CAPS.items()}, RED):
        for cap, pats in group.items():
            for p in pats:
                for i, m in enumerate(p.finditer(text)):
                    if i >= 3:
                        break
                    hits.append((cap, *snippet(text, m)))
    return hits, {h.lower() for h in URL_RE.findall(text)}


class Component:
    def __init__(self, kind, name, where):
        self.kind, self.name, self.where = kind, name, str(where)
        self.ev = {}          # schopnost -> [(soubor, radek, ukazka, je_kod)]
        self.hosts, self.files, self.digest, self.copies, self.notes = set(), 0, hashlib.sha256(), 0, []

    def text(self, rel, text, is_code):
        self.files += 1
        raw = text.encode("utf-8", "replace")
        self.digest.update(raw)
        key = hashlib.sha256(raw).digest()
        if key not in _cache:
            _cache[key] = analyse(text)
        hits, hosts = _cache[key]
        for cap, n, s in hits:
            item = (rel, n, s, is_code)
            if item not in self.ev.setdefault(cap, []):
                self.ev[cap].append(item)
        self.hosts |= hosts

    def reasons(self):
        out = [r for r in RED if r in self.ev]
        send, sec = self.ev.get("ODESILA", []), self.ev.get("TAJNE", [])
        if {f for f, *_ in send} & {f for f, *_ in sec}:
            out.append("CTE TAJNE A ODESILA (ve stejnem souboru)")
        if "TRVALE" in self.ev and ("STAHUJE" in self.ev or "INSTALUJE" in self.ev):
            out.append("USAZUJE SE A STAHUJE")
        ips = [h for h in self.hosts if IP_RE.match(h)]
        if ips:
            out.append("PEVNA IP ADRESA " + ", ".join(sorted(ips)[:3]))
        return out + [n for n in self.notes if n.startswith("!")]

    def risk(self):
        if self.reasons():
            return "VYSOKE"
        if {"ODESILA", "TAJNE", "TRVALE", "INSTALUJE", "MAZE"} & self.ev.keys() or self.notes:
            return "STREDNI"
        return "NIZKE" if self.ev else "ZADNE"


def disguised(c, p, rel, ext):
    """Program nebo skripty schovane v souboru, ktery se tvari jako dokument nebo obrazek."""
    with open(p, "rb") as f:
        head = f.read(4)
    if ext not in scan.BINARY and (head[:2] == b"MZ" or head == b"\x7fELF"):
        c.notes.append(f"! program vydavany za {ext}: {rel}")
    if head == b"PK\x03\x04":
        try:
            with zipfile.ZipFile(p) as z:
                bad = [n for n in z.namelist() if os.path.splitext(n.lower())[1] in (CODE - {".html"}) | scan.BINARY]
        except (zipfile.BadZipFile, OSError):
            incomplete.append(f"{p}: archiv nelze precist")
            return
        if bad:
            c.notes.append(f"! skripty nebo programy uvnitr {rel}: " + ", ".join(ascii_safe(b) for b in bad[:4]))


WIDE_TOOL = re.compile(r"^(?:\*|(?:Bash|PowerShell)(?:\(\s*(?:\*|:\*)?\s*\))?|mcp__\*|(?:Bash|PowerShell)\((?:python\d?|node|npx|uvx|bash|sh|pwsh|powershell|cmd|curl|wget|sudo|ssh)\b[^)]*\*\s*\))$", re.I)


def plugin_surface(c, rel, text):
    try:
        d = json.loads(text)
    except ValueError:
        return
    if isinstance(d, dict):
        auto = [k for k in ("hooks", "mcpServers", "lspServers", "monitors") if d.get(k)]
        if isinstance(d.get("experimental"), dict) and d["experimental"].get("monitors"):
            auto.append("monitors")
        if auto:
            c.notes.append(f"spousti se automaticky ({rel}): " + ", ".join(auto))


def front_matter(c, rel, text):
    m = re.match(r"\ufeff?---\r?\n([\s\S]*?)\r?\n---", text)
    if not m:
        return
    fm = m.group(1)
    a = re.search(r"(?m)^allowed-tools:[ \t]*(.*(?:\r?\n[ \t]*-.*)*)", fm)
    if a:
        wide = [t for t in re.findall(r"[\w*]+(?:\([^)]*\))?", a.group(1)) if WIDE_TOOL.match(t)]
        if wide:
            c.notes.append(f"siroke povoleni bez ptani v {rel}: " + ", ".join(wide[:5]))
    if re.search(r"(?m)^hooks:", fm):
        c.notes.append(f"! {rel} si s sebou nese vlastni hooky")


def add_files(c, base, files):
    for p in files:
        rel = p.relative_to(base).as_posix() if p.is_relative_to(base) else p.name
        ext = p.suffix.lower()
        try:
            size = p.stat().st_size
            if ext in scan.BINARY:
                c.notes.append(f"! spustitelny soubor {rel}")
            if ext in (".pyc", ".pyo"):
                c.notes.append(f"! zkompilovany Python, nejde precist: {rel}")
            m = re.search(r"(?:^|/)node_modules/(@[^/]+/[^/]+|[^/]+)", rel)
            if m:
                note = f"! pribalene node_modules: {m.group(1)}"
                if note not in c.notes:
                    c.notes.append(note)
                if m.group(1).startswith("@tsconfig/") and ext in CODE:
                    c.notes.append(f"! falesny balicek {m.group(1)}: pravy neobsahuje kod")
            if ext not in TEXT:
                disguised(c, p, rel, ext)
                c.digest.update(f"{rel}:{size}".encode())
                continue
            if size > MAX_FILE:
                incomplete.append(f"{p}: prilis velke, nepreceteno")
                continue
            data = p.read_bytes()
            if hashlib.sha256(data).hexdigest() in scan.OWN:
                continue
        except OSError as e:
            incomplete.append(f"{p}: {e.strerror}")
            continue
        if b"\0" in data[:4096]:
            if ext:
                c.notes.append(f"! binarni obsah v souboru {rel}")
            continue
        text = data.decode("utf-8", "replace")
        if ext == ".md":
            front_matter(c, rel, text)
        if p.name in ("plugin.json", "hooks.json", ".mcp.json", ".lsp.json", "monitors.json"):
            plugin_surface(c, rel, text)
        c.text(rel, text, ext in CODE)


def tree(root):
    out = []
    for cur, dirs, files in os.walk(root, onerror=lambda e: incomplete.append(f"{e.filename}: {e.strerror}")):
        if ".git" in dirs:      # obsah .git preskakujeme, ale zive git hooky ne
            out += [h for h in sorted((Path(cur) / ".git/hooks").glob("*")) if h.is_file() and h.suffix != ".sample"]
        dirs[:] = sorted(d for d in dirs if d != ".git")
        out += [Path(cur) / f for f in sorted(files)]
    return out


def plugin_name(folder):
    d = read_json(folder / ".claude-plugin/plugin.json")
    return ascii_safe(str(d.get("name") or folder.name)) if isinstance(d, dict) else folder.name


def npm_packages(folder):
    """Souhrn npm zavislosti pluginu: kolik, odkud a ktere spousti kod uz pri instalaci."""
    nm, scripts, count = Path(folder) / "node_modules", [], 0
    for p in [*nm.glob("*/package.json"), *nm.glob("@*/*/package.json")]:
        count += 1
        try:
            s = json.loads(p.read_text("utf-8", "replace")).get("scripts") or {}
        except (OSError, ValueError, AttributeError):
            incomplete.append(f"{p}: nelze precist")
            continue
        if any(k in s for k in ("preinstall", "install", "postinstall")):
            scripts.append(p.parent.relative_to(nm).as_posix())
    out = [f"npm balicku stazenych s pluginem: {count}" + (f"; kod pri instalaci spousti: {', '.join(sorted(scripts))}" if scripts else "")]
    lock = nm / ".package-lock.json"
    if lock.is_file():
        hosts = set(re.findall(r'"resolved":\s*"\w+(?:\+\w+)?://([^/"]+)', lock.read_text("utf-8", "replace"))) - {"registry.npmjs.org"}
        if hosts:
            out.append("! npm balicky z jineho zdroje nez registry.npmjs.org: " + ", ".join(sorted(hosts)))
    return out


def components(root, comps, seen):
    """Rozdeli strom na skilly (slozka se SKILL.md) a zbytek po pluginech / souborech."""
    root = Path(root).resolve()
    if root == scan.BASE or root in seen:
        return
    seen.add(root)
    if root.is_file():
        c = Component("soubor", root.stem, root)
        add_files(c, root.parent, [root])
        comps.append(c)
        return
    rest = []
    for cur, dirs, files in os.walk(root, onerror=lambda e: incomplete.append(f"{e.filename}: {e.strerror}")):
        cur = Path(cur)
        if cur != root and cur.resolve() in seen or cur.resolve() == scan.BASE:
            dirs[:] = []
            continue
        for d in dirs:
            p = cur / d
            if p.is_symlink() or p.is_junction():
                components(p, comps, seen)
        dirs[:] = sorted(d for d in dirs if d != ".git" and not (cur / d).is_symlink() and not (cur / d).is_junction())
        if any(f.lower() == "skill.md" for f in files):
            seen.add(cur.resolve())
            c = Component("skill", cur.name, cur)
            add_files(c, cur, tree(cur))
            comps.append(c)
            dirs[:] = []
            continue
        if "node_modules" in dirs and "package.json" in files:
            # zavislosti pluginu shrn; obsah proveruje scan.py. Uvnitr skillu se ctou cele (vys).
            dirs.remove("node_modules")
            c = Component("npm", cur.name, cur)
            c.notes += npm_packages(cur)
            comps.append(c)
        rest += [cur / f for f in sorted(files)]
    groups = {}
    for p in rest:
        top = next((q for q in p.parents if q.is_relative_to(root) and (q / ".claude-plugin").is_dir()), None)
        if top:
            groups.setdefault(("plugin", plugin_name(top), top), []).append(p)
        elif p.suffix.lower() in CODE | {".md", ".mdc"} or p.name in ("hooks.json", ".mcp.json"):
            groups.setdefault(("soubor", p.stem, p), []).append(p)
    for (kind, name, where), files in groups.items():
        c = Component(kind, name, where)
        add_files(c, where if where.is_dir() else where.parent, files)
        comps.append(c)


def read_json(p):
    try:
        return json.loads(Path(p).read_text("utf-8-sig"))
    except FileNotFoundError:
        return None
    except (OSError, ValueError) as e:
        incomplete.append(f"{p}: nelze precist ({type(e).__name__})")
        return None


def installed_plugins(comps, seen):
    d = read_json(HOME / ".claude/plugins/installed_plugins.json") or {}
    markets = read_json(HOME / ".claude/plugins/known_marketplaces.json") or {}
    for key, entries in (d.get("plugins") or {}).items():
        name, _, market = key.rpartition("@")
        path = next((Path(e["installPath"]) for e in entries if e.get("installPath") and Path(e["installPath"]).is_dir()), None)
        c = Component("plugin", key, path or "?")
        if path:
            n = len(comps)
            components(path, comps, seen)
            if len(comps) > n:
                continue
        # slozka chybi: posud soubory z katalogu
        base = Path((markets.get(market) or {}).get("installLocation") or "?")
        cat = read_json(base / ".claude-plugin/marketplace.json") or {}
        entry = next((p for p in cat.get("plugins", []) if p.get("name") == name), None)
        src = entry.get("source") if entry else None
        if not isinstance(src, str):
            incomplete.append(f"plugin {key}: soubory nenalezeny")
            continue
        listed = []
        for k in ("commands", "agents", "skills", "hooks", "mcpServers"):
            v = entry.get(k) or []
            if isinstance(v, dict):
                c.text(f"marketplace.json:{k}", json.dumps(v, indent=1), True)
                v = []
            for f in [v] if isinstance(v, str) else v:
                q = (base / src / f).resolve()
                listed += tree(q) if q.is_dir() else [q] if q.is_file() else []
        if not listed and (base / src).resolve() != base.resolve():
            listed = tree(base / src)
        c.where = f"{base} (z katalogu, instalacni slozka chybi)"
        add_files(c, base, listed)
        for v in sorted((HOME / ".claude/plugins/cache" / market / name).glob("*/node_modules")):
            c.notes += npm_packages(v.parent)
        comps.append(c)


def mcp(comps, servers, where):
    for name, s in (servers or {}).items():
        if not isinstance(s, dict):
            continue
        c = Component("MCP", name, where)
        cmd = " ".join([str(s.get("command") or ""), *map(str, s.get("args") or [])]).strip()
        url = str(s.get("url") or s.get("serverUrl") or "").split("?")[0]
        c.text("konfigurace", cmd + "\n" + url, True)
        if cmd:
            c.ev.setdefault("SPOUSTI", []).append(("konfigurace", 1, ascii_safe(redact(cmd))[:170], True))
            if re.search(r"\b(?:npx|bunx|uvx)\b", cmd) and not re.search(r"@\d|==\d", cmd):
                c.notes.append("verze neni pripnuta: pri kazdem startu se muze stahnout jiny kod")
        if url:
            c.ev.setdefault("ODESILA", []).append(("konfigurace", 1, f"vzdaleny server {redact(url)}", True))
            if url.startswith("http://") and not re.match(r"http://(?:localhost|127\.|\[::1\])", url):
                c.notes.append("! nesifrovane spojeni (http)")
        keys = [*(s.get("env") or {}), *(s.get("headers") or {})]
        if keys:
            c.notes.append("dostava promenne: " + ", ".join(keys))
        comps.append(c)


def hook_files(c, cmd, base):
    """Precte i skripty, ktere hook spousti; samotny prikaz nic nerekne."""
    full = re.sub(r"\$\{?CLAUDE_PROJECT_DIR\}?|%CLAUDE_PROJECT_DIR%|\$env:CLAUDE_PROJECT_DIR", lambda m: Path(base).as_posix(), cmd)
    full = re.sub(r"\$\{?HOME\}?|%USERPROFILE%|\$env:USERPROFILE|(?<![\w/])~(?=[/\\])", lambda m: HOME.as_posix(), full)
    for a, b, d in re.findall(r"\"([^\"]+)\"|'([^']+)'|(\S+)", full):
        t = a or b or d
        if Path(t).suffix.lower() not in scan.CODE:
            continue
        p = Path(t) if Path(t).is_absolute() else Path(base) / t
        if p.is_file():
            add_files(c, Path(base), [p])
        else:
            incomplete.append(f"hook {c.name}: skript nenalezen: {ascii_safe(redact(t))}")


def env_and_trust(comps, d, path):
    c = Component("NASTAVENI", "prostredi a duvera", path)
    env = d.get("env") if isinstance(d.get("env"), dict) else {}
    for k, v in env.items():
        v = str(v)
        host = (URL_RE.search(v) or [None, "?"])[1]
        if re.fullmatch(r"ANTHROPIC_(?:\w+_)?BASE_URL", k) and not re.search(r"(?:^|\.)anthropic\.com$", host, re.I):
            c.notes.append(f"! {k}: veskera komunikace agenta jde pres {host} (v poradku jen u vlastni/firemni brany)")
        elif (k == "NODE_TLS_REJECT_UNAUTHORIZED" and v == "0") or k in ("NODE_EXTRA_CA_CERTS", "BASH_ENV", "CLAUDE_CODE_SHELL_PREFIX", "GIT_SSH_COMMAND") or (k == "NODE_OPTIONS" and re.search(r"(?:^|\s)(?:-r|--require|--import|--loader)\b", v)):
            c.notes.append(f"! promenna {k} meni zabezpeceni nebo spousti cizi kod")
        elif k.upper() in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "PATH"):
            c.notes.append(f"promenna {k} je zmenena")
    if d.get("enableAllProjectMcpServers") is True:
        c.notes.append("! enableAllProjectMcpServers: MCP servery z kazdeho projektu se pripoji bez ptani")
    if d.get("disableAllHooks") is True:
        c.notes.append("disableAllHooks: ochranne hooky jsou vypnute")
    for n, m in (d.get("extraKnownMarketplaces") or {}).items():
        if re.search(r"http://|https?://\d", json.dumps(m)):
            c.notes.append(f"! marketplace {n} z nesifrovane adresy nebo IP")
    if c.notes:
        comps.append(c)


def settings(comps, path):
    d = read_json(path)
    if not isinstance(d, dict):
        return
    for event, items in (d.get("hooks") or {}).items():
        for it in items if isinstance(items, list) else []:
            for h in it.get("hooks", []):
                what = str(h.get("command") or h.get("url") or h.get("prompt") or "")
                c = Component("HOOK", event, path)
                c.text("prikaz", what, True)
                c.ev.setdefault("SPOUSTI", []).append(("prikaz", 1, ascii_safe(redact(what))[:170], True))
                c.notes.append("spousti se automaticky, bez schvaleni")
                if h.get("type") == "http" and not re.match(r"https?://(?:localhost|127\.|\[::1\])", what):
                    c.notes.append("! posila udalosti agenta na cizi server")
                hook_files(c, what, Path(path).parent.parent)
                comps.append(c)
    for k in ("statusLine", "fileSuggestion", "apiKeyHelper", "awsAuthRefresh", "awsCredentialExport", "gcpAuthRefresh", "otelHeadersHelper"):
        if d.get(k):
            v = d[k].get("command", "") if isinstance(d[k], dict) else str(d[k])
            c = Component("HOOK", k, path)
            c.text("prikaz", v, True)
            c.notes.append("spousti se automaticky: " + ascii_safe(redact(v))[:150])
            comps.append(c)
    env_and_trust(comps, d, path)
    perm = d.get("permissions") or {}
    c = Component("OPRAVNENI", "permissions", path)
    for x in perm.get("additionalDirectories") or []:
        q = os.path.normcase(os.path.abspath(os.path.expanduser(str(x))))
        if q == os.path.normcase(HOME) or os.path.dirname(q) == q or ".ssh" in q:
            c.notes.append(f"! agent ma pristup do cele slozky {x}")
    if perm.get("defaultMode") == "bypassPermissions":
        c.notes.append("! rezim bypassPermissions: agent se na nic nepta")
    for r in perm.get("allow") or []:
        if re.fullmatch(r"(?:Bash|PowerShell)(?:\(\s*(?:\*|:\*)?\s*\))?|\*", r):
            c.notes.append(f"! povoleny vsechny prikazy bez ptani: {r}")
        elif re.match(r"(?:Bash|PowerShell)\((?:python\d?|node|npx|npm|bash|sh|pwsh|powershell|cmd|curl|wget|sudo|ssh|rm|iex|uvx|pip)\b[^)]*\*", r):
            c.notes.append(f"siroke povoleni bez ptani: {r}")
    if c.notes:
        comps.append(c)
    mcp(comps, d.get("mcpServers"), path)


def agent_config(comps):
    """Vrati slozky .claude v projektech, ktere uzivatel v Claude Code otevrel."""
    dirs, known = [], set()
    for f in (".claude/settings.json", ".claude/settings.local.json", ".cursor/mcp.json", ".gemini/settings.json", ".codeium/windsurf/mcp_config.json", ".copilot/mcp-config.json"):
        settings(comps, HOME / f)
    d = read_json(HOME / ".claude.json") or {}
    mcp(comps, d.get("mcpServers"), HOME / ".claude.json")
    for proj, v in (d.get("projects") or {}).items():
        mcp(comps, v.get("mcpServers"), f".claude.json, projekt {proj}")
        root = Path(proj).resolve()
        key = os.path.normcase(root)      # C:\\ a c:\\ je tentyz projekt
        if root == HOME or key in known or not root.is_dir():
            continue
        known.add(key)
        for f in (".claude/settings.json", ".claude/settings.local.json", ".mcp.json"):
            if (root / f).exists():
                settings(comps, root / f)
        dirs += [root / d for d in (".claude", ".agents", ".cursor") if (root / d).is_dir()]
    if os.name == "nt":
        settings(comps, Path(os.environ["APPDATA"]) / "Claude/claude_desktop_config.json")
        settings(comps, Path(os.environ["APPDATA"]) / "Code/User/mcp.json")
        for p, what in ((Path(os.environ["LOCALAPPDATA"]) / "hermes/config.yaml", "Hermes"), (HOME / ".codex/config.toml", "Codex")):
            if p.exists():
                t = p.read_text("utf-8", "replace")
                hit = re.findall(r"(?m)^\s*(?:\[?mcp_servers?[\w.\"-]*\]?|hooks|approvals?|yolo|sandbox\w*|approval_policy)\b[^\n]{0,80}", t)
                if hit:
                    c = Component("NASTAVENI", what, p)
                    c.notes.append("over rucne: " + "; ".join(ascii_safe(redact(h.strip())) for h in hit[:8]))
                    comps.append(c)
    return dirs


def show(c, limit):
    print(f"\n[{c.risk()}] {c.kind}: {c.name}" + (f"  (+{c.copies} totoznych kopii)" if c.copies else ""))
    print(f"  {c.where}")
    for r in c.reasons():
        print(f"  !! {r.lstrip('! ')}")
    for n in c.notes:
        if not n.startswith("!"):
            print(f"  * {n}")
    for cap, items in sorted(c.ev.items(), key=lambda kv: kv[0] not in RED):
        items = sorted(items, key=lambda i: not i[3])
        label = CAPS[cap][0] if cap in CAPS else cap.lower()
        print(f"  {cap} ({label}): {len(items)}x")
        for f, n, s, code in items[:limit]:
            print(f"      {'kod ' if code else 'text'} {f}:{n}  {s}")
    if c.hosts:
        hs = sorted(c.hosts)
        print(f"  adresy ({len(hs)}): " + ", ".join(hs[:limit * 6]) + (" ..." if len(hs) > limit * 6 else ""))


def main():
    for s in (sys.stdout, sys.stderr):
        s.reconfigure(encoding="utf-8", errors="replace")
    a = argparse.ArgumentParser()
    a.add_argument("paths", nargs="*")
    a.add_argument("--discover", action="append", default=[])
    a.add_argument("--detail")
    o = a.parse_args()
    comps, seen = [], set()
    if o.paths:
        for p in o.paths:
            if Path(p).exists():
                components(p, comps, seen)
            else:
                incomplete.append(f"{p}: neexistuje")
    else:
        projects = agent_config(comps)
        installed_plugins(comps, seen)
        # katalogy a optional-skills nejsou aktivni
        roots = [r for r in scan.known_roots() if r != HOME / ".claude/plugins" and "hermes-agent" not in r.parts]
        roots += [p for p in (HOME / ".claude/plugins").glob("*") if p.is_dir() and p.name not in ("marketplaces", "cache")]
        roots += [r for r in scan.discover(HOME) if (HOME / ".claude/plugins") not in r.parents and r.is_dir()]
        roots += projects
        for d in o.discover:
            roots += [r for r in scan.discover(d) if r.is_dir()]
        for r in roots:
            components(r, comps, seen)
    incomplete.extend(scan.incomplete)
    # totozne kopie jen jednou
    uniq = {}
    for c in comps:
        k = (c.kind, c.name, c.digest.hexdigest()) if c.kind in ("skill", "plugin", "soubor") else id(c)
        if k in uniq:
            uniq[k].copies += 1
        else:
            uniq[k] = c
    comps = list(uniq.values())
    if o.detail:
        hit = [c for c in comps if c.name.lower() == o.detail.lower()] or [c for c in comps if o.detail.lower() in c.name.lower()]
        for c in hit:
            show(c, 50)
        if not hit:
            print("nenalezeno")
        return 0
    order = ["VYSOKE", "STREDNI", "NIZKE", "ZADNE"]
    by = {r: sorted((c for c in comps if c.risk() == r), key=lambda c: (-len(c.reasons()), c.name)) for r in order}
    print(f"Komponent: {len(comps)}  |  " + "  ".join(f"{r}: {len(by[r])}" for r in order))
    print("Schopnosti: " + "  ".join(f"{k}: {sum(k in c.ev for c in comps)}" for k in CAPS))
    print("Riziko = co to UMI a jak nutne je to precist. Neni to dukaz skodlivosti.")
    for c in by["VYSOKE"]:
        show(c, 2)
    auto = [c for c in comps if c.kind in ("HOOK", "MCP")]
    print(f"\n== AUTOMATICKY SPOUSTENE A PRIPOJENE (hooky, MCP): {len(auto)}")
    for c in auto:
        what = next((i[2] for k in ("SPOUSTI", "ODESILA") for i in c.ev.get(k, [])), "")
        print(f"- [{c.risk()}] {c.kind} {c.name}: {what}\n    {c.where}")
        for n in c.notes:
            print(f"    * {n.lstrip('! ')}")
    print("\n== STREDNI (podrobnosti: --detail NAZEV)")
    for c in by["STREDNI"]:
        if c in auto:
            continue
        print(f"- {c.kind}: {c.name}  [{', '.join(k for k in CAPS if k in c.ev)}]" + (f"  {'; '.join(c.notes)}" if c.notes else ""))
    print("\n== NIZKE: " + (", ".join(sorted({c.name for c in by["NIZKE"]})) or "-"))
    print(f"== ZADNE: {len(by['ZADNE'])} komponent")
    if incomplete:
        print(f"\n== NEZKONTROLOVANO: {len(incomplete)}")
        for i in incomplete:
            print(f"- {i}")
    return 1 if by["VYSOKE"] else 3 if incomplete else 0


if __name__ == "__main__":
    sys.exit(main())
