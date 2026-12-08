"""Detect installs and downloads in shell commands, and describe them with metadata only (MEE-30).

Runs locally. What leaves the machine: the kind (install, download, piped script, made executable, connector
download), the package manager, up to 5 short package names, the source domain (and, since MEE-68, the domains of
every source in the command), a file category and a short file name. Never the full command, full URLs, paths or
script contents. Best effort: anything it can't parse
is "not an install or download" (fail open).
"""
import posixpath
import re
from urllib.parse import urlsplit

from deletion import _segments, _strip_wrappers

MAX_NAMES = 5
URL = re.compile(r"(?:https?|ftp)://[^\s'\"<>|;&)]+", re.I)
PIPED = re.compile(r"\b(curl|wget)\b[^|;&]*\|\s*(?:sudo\s+(?:-\S+\s+)*)?(?:env\s+\S+=\S+\s+)*"
                   r"(sh|bash|zsh|dash|ksh|fish|python3?|perl|ruby|node)\b", re.I)
SUBSHELL = re.compile(r"\b(sh|bash|zsh|python3?)\s+(?:-c\s+)?[\"']?(?:\$\(|<\(|`)\s*(curl|wget)\b", re.I)
INSTALLER = {".pkg", ".dmg", ".msi", ".exe", ".deb", ".rpm", ".apk", ".appimage", ".app", ".mpkg"}
SCRIPT = {".sh", ".bash", ".zsh", ".command", ".ps1", ".bat", ".cmd", ".py", ".rb", ".pl", ".js", ".mjs"}
ARCHIVE = {".zip", ".tar", ".gz", ".tgz", ".xz", ".bz2", ".7z", ".rar", ".whl", ".jar", ".tbz", ".zst"}
DOCUMENT = {".pdf", ".doc", ".docx", ".txt", ".md", ".csv", ".xls", ".xlsx", ".ppt", ".pptx", ".json", ".xml",
            ".png", ".jpg", ".jpeg", ".gif", ".svg", ".mp4", ".mp3"}
GLOBAL_MANAGERS = {"brew", "apt", "apt-get", "gem", "cargo", "pipx", "snap", "port", "dnf", "yum", "pacman", "choco",
                   "winget"}
NAME = re.compile(r"[^A-Za-z0-9@/._+=-]")


def file_kind(name):
    ext = posixpath.splitext(str(name or "").lower().split("?")[0])[1]
    if name and str(name).lower().endswith((".tar.gz", ".tar.xz", ".tar.bz2")):
        return "archive"
    if ext in INSTALLER:
        return "installer"
    if ext in SCRIPT:
        return "script"
    if ext in ARCHIVE:
        return "archive"
    if ext in DOCUMENT:
        return "document"
    return "other" if ext else "unknown"


def domain_of(url):
    """The host of a URL, git or scp address (lowercase, no user or port)."""
    if not isinstance(url, str):
        return None
    text = url.strip()
    if text.startswith("git+"):
        text = text[4:]
    match = re.match(r"^[\w.-]+@([\w.-]+):", text)            # git@github.com:org/repo, user@host:path
    if match:
        host = match.group(1)
    else:
        try:
            host = urlsplit(text if "://" in text else "//" + text).hostname or ""
        except ValueError:
            host = ""
    host = re.sub(r"[^a-z0-9.-]", "", host.lower())[:100]
    return host or None


def short(value, limit=60):
    """Package names: letters, digits and @/._+=- only."""
    text = NAME.sub("", str(value or ""))[:limit]
    return text or None


def file_name(value, limit=80):
    """File names: keep spaces and brackets, drop quotes, control and invisible characters."""
    text = " ".join(re.sub(r"[^\w .()+,-]", " ", str(value or "")).split())[:limit]
    return text or None


def _url_file(url):
    try:
        return posixpath.basename(urlsplit(url).path) or None
    except ValueError:
        return None


def _install(words, sudo):
    head = posixpath.basename(words[0])
    args = words[1:]
    manager, scope = head, "project"
    if head in ("python", "python3") and args[:2] == ["-m", "pip"]:
        manager, args = "pip", args[2:]
    elif head == "uv" and args[:1] == ["pip"]:
        manager, args = "pip", args[1:]
    if manager in ("pip", "pip3"):
        manager = "pip"
        if not args or args[0] != "install":
            return None
        args = args[1:]
        if any(a in ("--break-system-packages", "--system", "--user") for a in args):
            scope = "global"
    elif manager in ("npm", "pnpm", "bun"):
        if not args or args[0] not in ("install", "i", "add"):
            return None
        args = args[1:]
        if any(a in ("-g", "--global") for a in args):
            scope = "global"
    elif manager == "yarn":
        if args[:2] == ["global", "add"]:
            args, scope = args[2:], "global"
        elif args[:1] == ["add"]:
            args = args[1:]
        else:
            return None
    elif manager in ("npx", "uvx", "pnpx", "bunx"):
        args = [a for a in args if not a.startswith("-")][:1]       # the package it fetches and runs
    elif manager in ("conda", "mamba"):
        if not args or args[0] != "install":
            return None
        args = args[1:]
    elif manager in ("go",):
        if not args or args[0] not in ("install", "get"):
            return None
        args, scope = args[1:], "global"
    elif manager in GLOBAL_MANAGERS:
        if not args or args[0] not in ("install", "reinstall", "add", "-S"):
            if not (manager == "brew" and args[:1] in (["install"], ["cask"])):
                return None
        args, scope = args[1:], "global"
    else:
        return None
    if sudo:
        scope = "global"
    packages, from_file, domain, skip = [], False, None, False
    plain, own_index, extra_index = False, False, False      # MEE-68: does anything come from a default registry?
    for i, arg in enumerate(args):
        if skip:
            skip = False
            continue
        if arg in ("-r", "--requirement", "-c", "--constraint"):
            from_file, skip = True, True
            continue
        if arg in ("-i", "--index-url", "--extra-index-url", "--registry"):
            if i + 1 < len(args):
                domain = domain_of(args[i + 1]) or domain
            own_index |= arg != "--extra-index-url"
            extra_index |= arg == "--extra-index-url"
            skip = True
            continue
        if arg.startswith("--registry=") or arg.startswith("--index-url="):
            domain = domain_of(arg.split("=", 1)[1]) or domain
            own_index = True
            continue
        if arg.startswith("--extra-index-url="):
            domain = domain_of(arg.split("=", 1)[1]) or domain
            extra_index = True
            continue
        if arg.startswith("-"):
            continue
        if URL.match(arg) or arg.startswith(("git+", "git@")):
            domain = domain_of(arg) or domain
            packages.append(short(_url_file(arg) or "package-from-url"))
            continue
        packages.append(short(arg))
        plain = True
    packages = [p for p in packages if p]
    if manager in ("npm", "pnpm", "bun") and not packages:
        from_file = True                                            # installs package.json
    target = {"kind": "install", "manager": manager[:16], "scope": scope, "packages": packages[:MAX_NAMES],
              "count": len(packages), "from_file": from_file,
              "_default_registry": from_file or extra_index or (plain and not own_index)}
    if domain:
        target["domain"] = domain
    return target


def _download(words, raw_segment):
    head = posixpath.basename(words[0])
    if head == "git":
        if len(words) > 2 and words[1] == "clone":
            url = next((w for w in words[2:] if not w.startswith("-")), None)
            return {"kind": "download", "tool": "git", "domain": domain_of(url), "file_kind": "repository"}
        return None
    if head in ("scp", "rsync"):
        remote = next((w for w in words[1:-1] if re.match(r"^([\w.-]+@)?[\w.-]+:", w) and "://" not in w), None)
        if remote:
            return {"kind": "download", "tool": head, "domain": domain_of(remote if "@" in remote else "x@" + remote),
                    "file_kind": file_kind(remote.split(":", 1)[1])}
        return None
    if head not in ("curl", "wget"):
        return None
    urls = [w for w in words[1:] if URL.match(w)]
    if not urls:
        return None
    saving, out_name = head == "wget", None
    for i, word in enumerate(words[1:], start=1):
        if word in ("-o", "--output", "-O", "--output-document") and i + 1 < len(words) and not words[i + 1].startswith("-"):
            if head == "curl" and word == "-O":
                saving = True
                continue
            if words[i + 1] == "-":
                saving = False                                       # to stdout
            else:
                saving, out_name = True, words[i + 1]
        elif head == "curl" and (word in ("-O", "--remote-name", "--remote-name-all") or re.fullmatch(r"-[a-zA-Z]*O[a-zA-Z]*", word)):
            saving = True
        elif head == "wget" and re.fullmatch(r"-[a-zA-Z]*O-?", word) and word.endswith("-"):
            saving = False
        elif word in (">", ">>") and i + 1 < len(words):
            saving, out_name = True, words[i + 1]
    if not saving:
        return None                                                  # fetching to the screen isn't a download
    name = out_name or _url_file(urls[0])
    return {"kind": "download", "tool": head, "domain": domain_of(urls[0]), "file_kind": file_kind(name),
            "name": file_name(posixpath.basename(name or ""))}


REMOTE = re.compile(r"(?:^|[\s'\"])(?:git\+)?[\w.-]+@([\w.-]+):")


def sources(command, found=()):
    """MEE-68: every source host in a command, and whether that list is complete (no variables or command output
    that could name another source, and no install that also uses a default package registry)."""
    hosts = {domain_of(u) for u in URL.findall(command)} | {domain_of("x@" + h + ":") for h in REMOTE.findall(command)}
    complete = "$" not in command and "`" not in command and not any(t.get("_default_registry") for _, t in found)
    return sorted(h for h in hosts if h)[:20], complete


def detect(command, cwd=""):
    """Return (action_type, target) for the riskiest install or download in a command, or None."""
    if not isinstance(command, str) or not command.strip() or len(command) > 20000:
        return None
    piped = PIPED.search(command) or SUBSHELL.search(command)
    if piped:
        url = URL.search(command[piped.start():]) or URL.search(command)
        domains, complete = sources(command)
        return "dl_script", {"kind": "script", "tool": piped.group(1).lower() if piped.re is PIPED else piped.group(2).lower(),
                             "interpreter": (piped.group(2) if piped.re is PIPED else piped.group(1)).lower(),
                             "domain": domain_of(url.group(0)) if url else None, "domains": domains, "complete": complete}
    try:
        segments = list(_segments(command))
    except ValueError:
        return None
    found = []
    for words in segments:
        sudo = bool(words) and words[0] in ("sudo", "doas")
        words = _strip_wrappers(words)
        if not words:
            continue
        head = posixpath.basename(words[0])
        if head == "chmod" and any(re.fullmatch(r"(\+x|[ugoa]*\+[rw]*x[rw]*|0?[0-7]?[1357][0-7]{2})", w) for w in words[1:]):
            name = next((w for w in reversed(words[1:]) if not w.startswith(("-", "+")) and not w.isdigit()), None)
            found.append(("dl_executable", {"kind": "executable", "name": file_name(posixpath.basename(name or "")),
                                            "file_kind": file_kind(name)}))
            continue
        result = _install(words, sudo)
        if result:
            found.append(("dl_install", result))
            continue
        result = _download(words, None)
        if result:
            found.append(("dl_download", {k: v for k, v in result.items() if v is not None}))
    if not found:
        return None
    order = {"dl_executable": 0, "dl_download": 1, "dl_install": 2}
    found.sort(key=lambda item: (order[item[0]], item[1].get("scope") != "global"))
    action, target = found[0]
    domains, complete = sources(command, found)
    target = dict(target, domains=domains, complete=complete)
    return action, {k: v for k, v in target.items() if v is not None and not k.startswith("_")}


def connector_download(tool_short, tool_input, drive_cache=None):
    """Gmail attachment and Drive file downloads (metadata: the connector, a short name and a category)."""
    tool_input = tool_input if isinstance(tool_input, dict) else {}
    if tool_short == "download_gmail_attachment":
        name = tool_input.get("filename")
        return "dl_connector", {k: v for k, v in {"kind": "connector", "tool": "gmail", "name": file_name(name),
                                                    "file_kind": file_kind(name)}.items() if v is not None}
    if tool_short == "download_file_content":
        known = (drive_cache or {}).get(str(tool_input.get("fileId", ""))[:100])
        name = known[0] if known else None
        return "dl_connector", {k: v for k, v in {"kind": "connector", "tool": "drive", "name": file_name(name),
                                                    "file_kind": file_kind(name) if name else "unknown"}.items()
                                if v is not None}
    return None
