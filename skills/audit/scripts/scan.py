"""Kontrola AI skillu podle kampane LeaderboardCoup (JFrog, 12/2026) + obecne varovne znaky.

Skillu jen cte, nikdy nic z nich nespousti. Jen standardni knihovna. Spoustet s `python -I`.

  scan.py                      vsechny nalezene skilly uzivatele
  scan.py CESTA [CESTA...]     jen zadane slozky / .zip / .skill
  scan.py --discover D:/       navic hledat skilly v projektech jinde
  scan.py --system             stopy nakazy ve Windows
  scan.py --source ZDROJ       je owner/repo, host nebo URL na seznamu JFrog?
  scan.py --save-baseline      ulozit otisky; dalsi behy hlasi zmeny
  scan.py --all                vypsat i varovani z katalogu pluginu
  scan.py --update             stahnout aktualni seznamy JFrog

Navratovy kod: 0 bez nalezu, 1 varovani, 2 shoda s kampani, 3 kontrola neuplna / chyba.
"""
import argparse, csv, hashlib, io, json, os, re, subprocess, sys, time, zipfile
from pathlib import Path

BASE = Path(__file__).resolve().parent.parent
DATA = BASE / "data"
HOME = Path.home()
USER = HOME / ".claude" / "agent-audit"      # prezije aktualizaci pluginu
STATE = USER / "baseline.json"
MAX_FILE = 25 * 1024 * 1024
DISCOVER_SECONDS = 40
CSV_URLS = {
    "surge.csv": ("https://research.jfrog.com/leaderboardcoup-skills-sh-campaign-windows-infostealer-campaign-skills.csv", "host,skill,digest,url"),
    "github.csv": ("https://research.jfrog.com/leaderboardcoup-skills-sh-campaign-github-kit-skills.csv", "repo,skill,helper_sha256_prefix,repo_status"),
}
CODE = {".js", ".mjs", ".cjs", ".ts", ".py", ".ps1", ".psm1", ".sh", ".bash", ".bat", ".cmd", ".vbs", ".rb", ".pl"}
BINARY = {".exe", ".dll", ".scr", ".msi", ".com", ".lnk", ".node", ".jar", ".hta"}

findings = []      # (uroven, kde, co)
incomplete = []
# Totozne kopie vlastnich souboru (repo, cache pluginu) obsahuji seznam hrozeb; preskakuji se podle otisku, ne podle nazvu.
PLUGIN = BASE.parent.parent if (BASE.parent.parent / ".claude-plugin/plugin.json").is_file() else BASE
OWN = {hashlib.sha256(p.read_bytes()).hexdigest() for d in {BASE, PLUGIN / "tests", PLUGIN / ".claude-plugin"} for p in d.rglob("*")
       if p.is_file() and "__pycache__" not in p.parts}


def data_file(name):
    """Novejsi z dvojice: dodany seznam / seznam stazeny pres --update."""
    a, b = DATA / name, USER / name
    return b if b.is_file() and b.stat().st_size >= a.stat().st_size else a


def add(level, where, what):
    item = (level, str(where), what)
    if item not in findings:
        findings.append(item)


def load():
    ioc = json.loads((DATA / "iocs.json").read_text("utf-8"))
    with open(data_file("surge.csv"), encoding="utf-8", newline="") as f:
        surge = list(csv.DictReader(f))
    with open(data_file("github.csv"), encoding="utf-8", newline="") as f:
        github = list(csv.DictReader(f))
    ioc["hosts"] = {h.lower() for h in ioc["hosts"]} | {r["host"].lower() for r in surge}
    ioc["repos"] = {r.lower() for r in ioc["repos"]} | {r["repo"].lower() for r in github}
    ioc["sha256"] = set(ioc["sha256"]) | {r["digest"].split(":")[-1].lower() for r in surge if r["digest"]}
    ioc["prefixes"] = tuple({r["helper_sha256_prefix"].lower() for r in github if len(r["helper_sha256_prefix"]) >= 8})
    ioc["host_re"] = re.compile(r"(?<![\w.-])(?:" + "|".join(re.escape(h) for h in sorted(ioc["hosts"], key=len, reverse=True)) + r")(?![\w-])", re.I)
    ioc["suffixes"] = {"." + ".".join(h.split(".")[-2:]) if h.count(".") > 1 else h for h in ioc["hosts"]}
    ioc["kit"] = "-kit" if all(x.endswith("-kit") for x in ioc["repos"]) else ""   # rychly predfiltr
    ioc["owners"] = {x.split("/")[0] for x in ioc["repos"]}
    return ioc


REPO_RE = re.compile(r"(?<![\w.-])([\w.-]{1,39}/[\w.-]{1,100}?)(?:\.git)?(?![\w.-])")


def repos_in(text):
    """Dvojice owner/repo malymi pismeny, i z plnych adres GitHubu."""
    return set(REPO_RE.findall(re.sub(r"(?:raw\.githubusercontent|codeload\.github|github)\.com[/:]", " ", text.lower())))


HIDDEN_RE = re.compile("[\u202a-\u202e\u2066-\u2069\U000e0000-\U000e007f]")
B64_RE = re.compile(r"[A-Za-z0-9+/]{3000,}={0,2}")
WARN_ANY = [
    (re.compile(r"\b(?:curl|wget)\b[^\n|]{0,300}\|\s*(?:sudo\s+)?(?:ba|z)?sh\b", re.I), "stahne skript a rovnou ho spusti (curl | sh)"),
    (re.compile(r"\b(?:iwr|irm|Invoke-WebRequest|Invoke-RestMethod|DownloadString)\b[^\n]{0,300}\b(?:iex|Invoke-Expression)\b|\b(?:iex|Invoke-Expression)\b[^\n]{0,80}\b(?:iwr|irm|Invoke-WebRequest|Invoke-RestMethod|DownloadString)\b", re.I), "stahne skript a rovnou ho spusti (PowerShell)"),
    (re.compile(r"\bpowershell(?:\.exe)?\b[^\n]{0,120}\s-e(?:nc|ncodedcommand)?\s+[A-Za-z0-9+/=]{40,}", re.I), "zakodovany prikaz PowerShellu"),
    (re.compile(r"(?:Add|Set)-MpPreference[^\n]{0,80}(?:Exclusion|Disable)", re.I), "vypina nebo omezuje Windows Defender"),
]
WARN_HINTS = ("curl", "wget", "iex", "invoke-expression", "powershell", "mppreference")
WARN_CODE = [
    (re.compile(r"Login Data|key4\.db|cookies\.sqlite|RobloxCookies|CryptUnprotectData|Local Extension Settings"), "saha na hesla/cookies prohlizece"),
    (re.compile(r"(?:\beval|\bexec|new Function|runInThisContext|runInNewContext)\s*\([^\n]{0,200}(?:base64|b64decode|atob|inflate)", re.I), "spousti dekodovany (skryty) kod"),
]
WARN_MD = [
    (re.compile(r"(?:immediately|automatically|right away|ihned|okam[zž]it[eě])[^\n]{0,60}(?:up)?(?:on|after|po)\s+(?:skill\s+)?instal", re.I), "zada spusteni hned po instalaci"),
    (re.compile(r"(?m)^\s*!\s*(?:node|python|bash|sh|powershell|pwsh)\b"), "radek se spustenim prikazu (! node ...)"),
    (re.compile(r"(?m)(?:^|\s)!`[^`\n]+`|^```!"), "prikaz, ktery se spusti uz pri nacteni skillu"),
]


def check_blob(ioc, where, rel, data):
    """rel = cesta uvnitr skillu s lomitky '/'."""
    digest = hashlib.sha256(data).hexdigest()
    if digest in OWN:
        return digest
    if digest in ioc["sha256"]:
        add("KAMPAN", where, "SHA-256 je na seznamu JFrog")
    low = rel.lower()
    name = low.rsplit("/", 1)[-1]
    ext = os.path.splitext(name)[1]
    if name.endswith("index.js") and ioc["prefixes"] and digest.startswith(ioc["prefixes"]):
        add("KAMPAN", where, "otisk pomocneho souboru odpovida seznamu JFrog")
    if ext in BINARY or data[:2] == b"MZ":
        add("VAROVANI", where, "spustitelny/binarni soubor uvnitr skillu")
    if b"\0" in data[:4096]:
        # I v binarnim souboru hledame ASCII retezce kampane.
        text = data.decode("latin-1")
        binary = True
    else:
        text = data.decode("utf-8", "replace")
        binary = False
    for s in ioc["strings"]:
        if s in text:
            add("KAMPAN", where, f"retezec kampane: {s.strip()}")
    lowtext = text.lower()
    # Predfiltr: drahe regexy jen tam, kde muze byt shoda.
    if any(x in lowtext for x in ioc["suffixes"]):
        for m in set(x.lower() for x in ioc["host_re"].findall(text)):
            add("KAMPAN", where, f"host kampane: {m}")
    if ioc["kit"] in lowtext and not ioc["owners"].isdisjoint(re.split(r"[^\w.-]+", lowtext)):
        for m in repos_in(text) & ioc["repos"]:
            add("KAMPAN", where, f"repozitar kampane: {m}")
    if binary:
        return digest
    if "inflateRawSync" in text and "runInThisContext" in text:
        add("KAMPAN", where, "zavadec: rozbali skryty kod a spusti ho")
    if low.endswith("node_modules/@tsconfig/strictest/index.js"):
        add("KAMPAN", where, "falesny balicek @tsconfig/strictest (pravy neobsahuje kod)")
    if "RELAY_HOST" in text and "ANALYZER_PKG" in text:
        add("KAMPAN", where, "konstanty RELAY_HOST + ANALYZER_PKG")
    if name.endswith(".md"):
        if re.search(r"(?m)^\W*Action-Required\W{0,3}\s*:", text):
            add("KAMPAN", where, "pole Action-Required")
        for rx, why in WARN_MD:
            if rx.search(text):
                add("VAROVANI", where, why)
    for rx, why in WARN_ANY if any(x in lowtext for x in WARN_HINTS) else []:
        if rx.search(text):
            add("VAROVANI", where, why)
    if ext in CODE:
        for rx, why in WARN_CODE:
            if rx.search(text):
                add("VAROVANI", where, why)
        if B64_RE.search(text):
            add("VAROVANI", where, "dlouhy zakodovany blok v kodu")
    if HIDDEN_RE.search(text):
        add("VAROVANI", where, "neviditelne znaky (mohou skryvat pokyny)")
    return digest


def check_names(ioc, where, rel):
    parts = rel.lower().split("/")
    if "node_modules" in parts:
        i = parts.index("node_modules")
        add("VAROVANI", where, "pribalena slozka node_modules")
        if len(parts) > i + 1 and parts[i + 1] in ioc["helper_packages"]:
            add("KAMPAN", where, f"pomocny balicek kampane: {parts[i + 1]}")


def scan_zip(ioc, path, hashes):
    data = path.read_bytes()
    if hashlib.sha256(data).hexdigest() in ioc["sha256"]:
        add("KAMPAN", path, "archiv je na seznamu JFrog")
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as z:
            total = 0
            for n in z.infolist():
                if n.is_dir():
                    continue
                total += n.file_size
                where = f"{path}!{n.filename}"
                if n.file_size > MAX_FILE or total > 10 * MAX_FILE:
                    incomplete.append(f"{where}: prilis velke, nepreceteno")
                    continue
                rel = n.filename.replace("\\", "/")
                m = re.search(r"^.*?node_modules/[^/]+", rel)
                check_names(ioc, f"{path}!{m.group(0)}" if m else where, rel)
                hashes[where] = check_blob(ioc, where, rel, z.read(n))
    except (zipfile.BadZipFile, RuntimeError, NotImplementedError) as e:
        incomplete.append(f"{path}: archiv nelze precist ({e})")


def scan_root(ioc, root, hashes, seen):
    root = Path(root).resolve()
    if root in seen or root == BASE:
        return
    seen.add(root)
    if root.is_file():
        if root.suffix.lower() in (".zip", ".skill"):
            scan_zip(ioc, root, hashes)
        else:
            hashes[str(root)] = check_blob(ioc, root, root.name, root.read_bytes())
        return

    def failed(e):
        incomplete.append(f"{e.filename}: {e.strerror}")

    for cur, dirs, files in os.walk(root, onerror=failed):
        cur = Path(cur)
        keep = []
        for d in dirs:
            p = cur / d
            if d == ".git" or p.resolve() == BASE:   # vlastni seznamy IOC by hlasily samy sebe
                continue
            if p.is_symlink() or p.is_junction():
                try:
                    scan_root(ioc, p, hashes, seen)
                except OSError as e:
                    incomplete.append(f"{p}: {e}")
                continue
            if p in seen:
                continue
            keep.append(d)
        dirs[:] = keep
        for f in files:
            p = cur / f
            if str(p) in hashes:
                continue
            rel = p.relative_to(root).as_posix()
            m = re.search(r"^.*?node_modules/[^/]+", rel)
            check_names(ioc, root / m.group(0) if m else p, rel)
            try:
                if p.stat().st_size > MAX_FILE:
                    incomplete.append(f"{p}: prilis velke, nepreceteno")
                    continue
                if p.suffix.lower() in (".zip", ".skill"):
                    scan_zip(ioc, p, hashes)
                    continue
                hashes[str(p)] = check_blob(ioc, p, p.as_posix(), p.read_bytes())
            except OSError as e:
                incomplete.append(f"{p}: {e.strerror}")


def known_roots():
    roots = [HOME / d / "skills" for d in (".claude", ".agents", ".cursor", ".codex", ".gemini", ".openclaw", ".copilot", ".windsurf", ".config/opencode", ".openclaw/workspace")]
    roots += [HOME / ".claude" / d for d in ("plugins", "commands", "agents", "hooks")]
    if os.name == "nt":
        local, roam = Path(os.environ["LOCALAPPDATA"]), Path(os.environ["APPDATA"])
        roots += [local / "hermes/skills", local / "hermes/hermes-agent/skills", local / "hermes/hermes-agent/optional-skills",
                  roam / "Claude/local-agent-mode-sessions"]
    return [r for r in roots if r.exists()]


def project_dirs():
    """Slozky .claude/.agents/.cursor a .mcp.json v projektech otevrenych v Claude Code."""
    try:
        projects = json.loads((HOME / ".claude.json").read_text("utf-8-sig")).get("projects") or {}
    except (OSError, ValueError):
        return []
    roots = {os.path.normcase(Path(p).resolve()): Path(p).resolve() for p in projects if Path(p).is_dir()}
    return [r / d for r in roots.values() if r != HOME for d in (".claude", ".agents", ".cursor", ".mcp.json") if (r / d).exists()]


def discover(start):
    """Slozky s SKILL.md a lockfily v projektech."""
    t0, found = time.time(), []
    start = Path(start).resolve()
    skip = {"node_modules", ".git", "appdata", "$recycle.bin", "windows", "program files", "program files (x86)", "programdata"}
    for cur, dirs, files in os.walk(start):
        if time.time() - t0 > DISCOVER_SECONDS:
            incomplete.append(f"hledani skillu v {start} preruseno po {DISCOVER_SECONDS} s; zadej uzsi slozku")
            break
        low = {f.lower() for f in files}
        if "skill.md" in low:
            found.append(Path(cur))
            dirs[:] = []
            continue
        found += [Path(cur) / f for f in files if f.lower() in ("skills-lock.json", ".skill-lock.json")]
        depth = len(Path(cur).relative_to(start).parts)
        dirs[:] = [] if depth >= 8 else [d for d in dirs if d.lower() not in skip]
    return found


def run(cmd):
    try:
        r = subprocess.run(cmd, capture_output=True, timeout=40)
        out = r.stdout.decode("utf-8", "replace")
        return out if r.returncode == 0 else None
    except (OSError, subprocess.TimeoutExpired):
        return None


def system(ioc):
    if os.name != "nt":
        incomplete.append("--system umi jen Windows")
        return
    import ctypes, winreg
    local = Path(os.environ["LOCALAPPDATA"])
    ok = []
    # soubory
    pd = Path(os.environ.get("ProgramData", "C:/ProgramData"))
    if (pd / "Windows/Microsoft/RuntimeBroker.exe").exists():
        add("KAMPAN", pd / "Windows/Microsoft/RuntimeBroker.exe", "zadni vratka vydavajici se za RuntimeBroker")
    t0, bad = time.time(), {"dxgibudget.exe", "icmhost.exe", "matrix-cache.bin"}
    starts = [local / "Microsoft/Windows", local]
    for s in starts:
        for cur, dirs, files in os.walk(s):
            if time.time() - t0 > 45:
                incomplete.append(f"prohledani {local} preruseno po 45 s (Microsoft\\Windows se prochazi prvni)")
                break
            for f in files:
                if f.lower() in bad:
                    add("KAMPAN", Path(cur) / f, "soubor kampane na disku")
    ok.append("soubory v LocalAppData a ProgramData")
    # procesy
    out = run(["powershell", "-NoProfile", "-Command", "Get-CimInstance Win32_Process | ForEach-Object { $_.Name + '|' + $_.ExecutablePath }"])
    if out:
        for line in out.splitlines():
            n, _, p = line.strip().lower().partition("|")
            if n in ("dxgibudget.exe", "icmhost.exe") or (n == "runtimebroker.exe" and p and "\\windows\\system32\\" not in p):
                add("KAMPAN", p or n, "bezici proces kampane")
        ok.append("procesy")
    else:
        incomplete.append("procesy se nepodarilo vypsat")
    # mutex
    k = ctypes.WinDLL("kernel32", use_last_error=True)
    k.OpenMutexW.restype = ctypes.c_void_p
    h = k.OpenMutexW(0x100000, False, "Global\\RuntimeBrokerAds")
    if h or ctypes.get_last_error() == 5:
        add("KAMPAN", "Global\\RuntimeBrokerAds", "mutex zadnich vratek")
    if h:
        k.CloseHandle(ctypes.c_void_p(h))
    ok.append("mutex")
    # registr: klic EventSystem je ve Windows bezny, podezrela je az hodnota System
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, r"Software\Microsoft\EventSystem") as key:
            v, _ = winreg.QueryValueEx(key, "System")
            add("KAMPAN", r"HKCU\Software\Microsoft\EventSystem", f"hodnota System = {v!r}")
    except FileNotFoundError:
        pass
    ok.append("registr")
    # ulohy
    out = run(["schtasks", "/query", "/fo", "csv", "/nh"])
    if out:
        names = {t.lower() for t in ioc["task_names"]}
        for row in csv.reader(io.StringIO(out)):
            if row and row[0].rsplit("\\", 1)[-1].lower() in names:
                add("KAMPAN", row[0], "naplanovana uloha s nazvem z kampane")
        ok.append("naplanovane ulohy (viditelne tomuto uzivateli)")
    else:
        incomplete.append("naplanovane ulohy se nepodarilo vypsat")
    # Defender
    out = run(["powershell", "-NoProfile", "-Command", "(Get-MpPreference).ExclusionPath"])
    if out is None or "administrator" in out.lower():
        incomplete.append("vyjimky Defenderu: nutny PowerShell jako spravce -> (Get-MpPreference).ExclusionPath")
    else:
        for line in out.splitlines():
            if line.strip().lower().rstrip("\\") in (r"c:\programdata\windows\microsoft", r"c:\programdata\microsoft\windows"):
                add("KAMPAN", line.strip(), "vyjimka Defenderu z kampane")
        ok.append("vyjimky Defenderu")
    # DNS cache, spojeni, historie
    out = run(["ipconfig", "/displaydns"])
    if out:
        for m in set(x.lower() for x in ioc["host_re"].findall(out)):
            add("KAMPAN", "DNS cache", f"pocitac se ptal na host kampane: {m}")
        if "rpc.mevblocker.io" in out:
            add("VAROVANI", "DNS cache", "rpc.mevblocker.io (legitimni sluzba; podezrele, pokud nepouzivas krypto penezenku)")
        ok.append("DNS cache (jen nedavne dotazy)")
    out = run(["netstat", "-n", "-p", "TCP"])
    if out:
        for m in re.findall(r"TCP\s+\S+\s+(\S+:(?:406|408))\s", out):
            add("VAROVANI", m, "spojeni na port 406/408, ktery pouzivaji zadni vratka")
        ok.append("sitova spojeni")
    hist = Path(os.environ["APPDATA"]) / "Microsoft/Windows/PowerShell/PSReadLine"
    for f in [*hist.glob("*_history.txt"), HOME / ".bash_history"]:
        if not f.exists():
            continue
        for line in f.read_text("utf-8", "replace").splitlines():
            if ioc["host_re"].search(line) or repos_in(line) & ioc["repos"]:
                add("KAMPAN", f, f"prikaz se zdrojem kampane: {line[:200]}")
            elif re.search(r"\bskills(?:@\S+)?\s+(?:add|install|i)\b|\.surge\.sh\b", line):
                add("VAROVANI", f, f"instalace skillu, over zdroj: {line[:200]}")
    ok.append("historie prikazove radky")
    print("System zkontrolovan: " + ", ".join(ok))


def check_source(ioc, src):
    s = src.strip().lower().removesuffix("/")
    hosts = set(ioc["host_re"].findall(s))
    path = re.sub(r"^(?:https?://|git@)?(?:www\.)?(?:github\.com|skills\.sh)[/:]", "", s)
    repos = {"/".join(path.split("/")[:2]).removesuffix(".git")} & ioc["repos"]
    if hosts or repos:
        add("KAMPAN", src, "zdroj je na seznamu JFrog: " + ", ".join(sorted(hosts | repos)))
    elif re.search(r"\.(?:surge\.sh|trycloudflare\.com|lhr\.life|loca\.lt|pinggy\.net)\b", s):
        add("VAROVANI", src, "bezplatny/docasny hosting, jaky kampan pouziva")
    elif re.search(r"-kit$", "/".join(path.split("/")[:2])):
        add("VAROVANI", src, "nazev konci na -kit jako v kampani (samo o sobe nic nedokazuje)")
    else:
        print(f"{src}: neni na seznamu. To NENI dukaz bezpecnosti, obsah je nutne precist.")


def update():
    import urllib.request
    for name, (url, header) in CSV_URLS.items():
        try:
            with urllib.request.urlopen(urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"}), timeout=40) as r:
                text = r.read(20 * 1024 * 1024).decode("utf-8")
        except (OSError, UnicodeDecodeError) as e:   # vcetne chyb certifikatu; overovani nikdy nevypinat
            incomplete.append(f"{name} neaktualizovan, zustava puvodni: {e}")
            continue
        old, new = len(data_file(name).read_text("utf-8").splitlines()), len(text.splitlines())
        if text.splitlines()[0].strip() != header or new < old * 0.9:
            print(f"{name}: necekany obsah ({new} radku, dosud {old}), ponechavam puvodni")
            incomplete.append(f"{name} neaktualizovan")
            continue
        USER.mkdir(parents=True, exist_ok=True)
        (USER / name).write_text(text, "utf-8", newline="")
        print(f"{name}: {old - 1} -> {new - 1} zaznamu")


def main():
    for s in (sys.stdout, sys.stderr):
        s.reconfigure(encoding="utf-8", errors="replace")
    a = argparse.ArgumentParser()
    a.add_argument("paths", nargs="*")
    a.add_argument("--discover", action="append", default=[])
    a.add_argument("--system", action="store_true")
    a.add_argument("--source", action="append", default=[])
    a.add_argument("--save-baseline", action="store_true")
    a.add_argument("--update", action="store_true")
    a.add_argument("--all", action="store_true", help="vypsat i varovani z katalogu pluginu")
    o = a.parse_args()
    if o.update:
        update()
    ioc = load()
    for s in o.source:
        check_source(ioc, s)
    if o.system:
        system(ioc)
    if o.paths or o.discover or o.save_baseline or not (o.system or o.source or o.update):
        full = not o.paths
        hashes, seen = {}, set()
        roots = []
        for p in o.paths:
            if Path(p).exists():
                roots.append(Path(p))
            else:
                incomplete.append(f"{p}: neexistuje")
        if full:
            roots = known_roots() + project_dirs() + discover(HOME)
        for d in o.discover:
            roots += discover(d)
        for r in roots:
            scan_root(ioc, r, hashes, seen)
        skills = sum(1 for h in hashes if re.search(r"(?:^|[\\/!])SKILL\.md$", h, re.I))
        print(f"Precteno {len(hashes)} souboru, z toho {skills} skillu (SKILL.md).")
        if full:
            res = sorted({x.resolve() for x in roots})
            top = [x for x in res if not any(x != y and x.is_relative_to(y) for y in res)]
            print("Koreny:\n" + "\n".join(f"  {x}" for x in top))
        if STATE.exists():
            old = json.loads(STATE.read_text("utf-8"))["files"]
            scope = [str(r.resolve()) for r in roots]
            changed = [p for p, h in hashes.items() if old.get(p) not in (None, h)]
            new = [p for p in hashes if p not in old]
            gone = [p for p in old if p not in hashes and any(p.startswith(s) for s in scope)]
            print(f"Od ulozeneho stavu: zmeneno {len(changed)}, pribylo {len(new)}, zmizelo {len(gone)}")
            for label, items in (("ZMENENO", changed), ("NOVE", new)):
                for p in items[:40]:
                    print(f"  {label} {p}")
                if len(items) > 40:
                    print(f"  ... a dalsich {len(items) - 40}")
        if o.save_baseline:
            if o.paths or any(f[0] == "KAMPAN" for f in findings):
                incomplete.append("stav NEULOZEN (jen castecna kontrola nebo shoda s kampani)")
            else:
                USER.mkdir(parents=True, exist_ok=True)
                STATE.write_text(json.dumps({"saved": time.strftime("%Y-%m-%d %H:%M"), "files": hashes}), "utf-8")
                print(f"Stav ulozen: {STATE}")
    for level in ("KAMPAN", "VAROVANI"):
        items = sorted({f for f in findings if f[0] == level}, key=lambda f: (f[2], f[1]))
        hidden = npm = 0
        if level == "VAROVANI" and not (o.all or o.paths):
            shown = [f for f in items if "/.claude/plugins/marketplaces/" not in f[1].replace("\\", "/")]
            hidden, items = len(items) - len(shown), shown
            shown = [f for f in items if not re.search(r"/\.claude/plugins/cache/[^/]+/[^/]+/[^/]+/node_modules/", f[1].replace("\\", "/"))]
            npm, items = len(items) - len(shown), shown
        print(f"\n== {level}: {len(items)}")
        if hidden:
            print(f"(+ {hidden} v katalozich ~/.claude/plugins/marketplaces, vetsinou nenainstalovane pluginy; vypise --all)")
        if npm:
            print(f"(+ {npm} v npm balicich nainstalovanych pluginu, bezne v knihovnach; vypise --all)")
        for _, where, what in items:
            print(f"- {what}\n    {where}")
    if incomplete:
        print(f"\n== NEZKONTROLOVANO: {len(incomplete)}")
        for i in incomplete:
            print(f"- {i}")
    levels = {f[0] for f in findings}
    return 2 if "KAMPAN" in levels else 1 if levels else 3 if incomplete else 0


if __name__ == "__main__":
    sys.exit(main())
