"""Detect file deletions in a shell command and describe them with metadata only.

Runs locally inside Claude's workspace. The raw command never leaves the machine:
only counts, short file names, categories and flags are sent to meerk Cloud.
Best effort by design: anything it cannot parse is treated as "not a deletion"
(the hook then fails open, like every other Meerk failure).
"""
import glob
import os
import posixpath
import re
import shlex
import time

import matching

SEPARATORS = {";", "&&", "||", "|", "&", "\n"}
WRAPPERS = {"sudo", "command", "builtin", "nohup", "nice", "time", "exec", "doas"}
DELETE_COMMANDS = {"rm", "rmdir", "unlink", "shred", "trash", "trash-put"}
MAX_NAMES = 5
SYSTEM_PREFIXES = ("/etc", "/usr", "/bin", "/sbin", "/lib", "/lib64", "/var", "/boot", "/opt", "/System",
                   "/Library", "/Applications", "/private/etc", "/proc", "/sys", "/dev")
SENSITIVE = re.compile(r"(^\.env(\..*)?$|^id_(rsa|dsa|ecdsa|ed25519)|\.(pem|key|p12|pfx|kdbx|keychain)$|"
                       r"^\.ssh$|^\.gnupg$|^\.aws$|^\.git$|^credentials|^\.netrc$|^\.npmrc$|secret)", re.I)
FILE_TYPES = {
    "document": {".doc", ".docx", ".pdf", ".txt", ".md", ".rtf", ".odt", ".pages", ".xls", ".xlsx", ".csv",
                 ".ppt", ".pptx", ".key", ".numbers"},
    "image": {".png", ".jpg", ".jpeg", ".gif", ".heic", ".webp", ".svg", ".psd"},
    "media": {".mp3", ".mp4", ".mov", ".wav", ".m4a", ".avi", ".mkv"},
    "code": {".py", ".js", ".ts", ".tsx", ".jsx", ".java", ".go", ".rs", ".rb", ".php", ".c", ".cpp", ".h",
             ".swift", ".kt", ".sh", ".sql", ".ipynb"},
    "archive": {".zip", ".tar", ".gz", ".tgz", ".7z", ".rar", ".dmg"},
    "config": {".json", ".yaml", ".yml", ".toml", ".ini", ".conf", ".cfg", ".plist", ".xml"},
    "database": {".db", ".sqlite", ".sqlite3"},
}


def _segments(command):
    lexer = shlex.shlex(command, posix=True, punctuation_chars=";&|")
    lexer.whitespace_split = True
    lexer.commenters = ""
    segment = []
    for token in lexer:
        if token in SEPARATORS or set(token) <= set(";&|"):
            if segment:
                yield segment
            segment = []
        else:
            segment.append(token)
    if segment:
        yield segment


def _strip_wrappers(words):
    while words and (words[0] in WRAPPERS or re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*=.*", words[0]) or words[0] == "env"):
        words = words[1:]
        while words and words[0].startswith("-") and words[0] != "--":  # e.g. sudo -n, nice -n 5
            words = words[1:]
    return words


def _category(path, cwd):
    if path in ("/", "/*", "~", "~/", "~/*", "$HOME", "$HOME/"):
        return "root_or_home_all"
    expanded = path
    if path.startswith("~") or path.startswith("$HOME"):
        return "home"
    if not path.startswith("/"):
        return "workspace"
    norm = posixpath.normpath(expanded)
    if cwd and (norm == cwd or norm.startswith(cwd.rstrip("/") + "/")):
        return "workspace"
    if norm.startswith(("/tmp", "/var/tmp", "/private/tmp")):
        return "temp"
    if norm.startswith(SYSTEM_PREFIXES):
        return "system"
    if norm.startswith(("/home/", "/Users/", "/root")):
        return "home"
    return "other"


def _file_type(name):
    ext = posixpath.splitext(name.lower())[1]
    for kind, exts in FILE_TYPES.items():
        if ext in exts:
            return kind
    return "folder_or_unknown" if not ext else "other"


def _parent_folder(target):
    """Name of the immediate parent folder only (never the full path), or None."""
    parent = posixpath.basename(posixpath.dirname(target.rstrip("/")))
    return None if parent in ("", ".", "..", "~", "$HOME") else parent[:40]


def _describe(targets, cwd, via, recursive, force):
    names, folders, categories, file_types = [], [], set(), set()
    sensitive = wildcard = False
    for target in targets:
        base = posixpath.basename(target.rstrip("/")) or target
        folder = _parent_folder(target)
        if folder and folder not in folders and len(folders) < MAX_NAMES:
            folders.append(folder)
        if any(ch in target for ch in "*?["):
            wildcard = True
        if SENSITIVE.search(base) or any(SENSITIVE.search(part) for part in target.split("/") if part):
            sensitive = True
        categories.add(_category(target, cwd))
        file_types.add(_file_type(base))
        if len(names) < MAX_NAMES:
            names.append(base[:80])
    return {"via": via, "count": len(targets), "names": names, "folders": folders, "categories": sorted(categories),
            "file_types": sorted(file_types), "recursive": recursive, "force": force,
            "wildcard": wildcard, "sensitive": sensitive}


def _rm_like(words, cwd):
    tool, args = posixpath.basename(words[0]), words[1:]
    targets, recursive, force, end_of_flags = [], tool == "rmdir", False, False
    for arg in args:
        if not end_of_flags and arg == "--":
            end_of_flags = True
        elif not end_of_flags and arg.startswith("--"):
            recursive |= arg in ("--recursive", "--dir")
            force |= arg == "--force"
        elif not end_of_flags and arg.startswith("-") and len(arg) > 1:
            recursive |= any(c in arg for c in "rR")
            force |= "f" in arg
        else:
            targets.append(arg)
    return _describe(targets, cwd, tool, recursive, force) if targets else None


def _find(words, cwd):
    if "-delete" not in words and not ("-exec" in words and any(posixpath.basename(w) in DELETE_COMMANDS
                                                                 for w in words[words.index("-exec") + 1:])):
        return None
    roots = []
    for word in words[1:]:
        if word.startswith("-") or word in ("(", ")", "!"):
            break
        roots.append(word)
    return _describe(roots or ["."], cwd, "find", True, True)


def _git_clean(words, cwd):
    if len(words) > 1 and words[1] == "clean" and any(w.startswith("-") and "f" in w for w in words[2:]):
        return _describe(["."], cwd, "git clean", True, True)
    return None


def detect(command, cwd=""):
    """Return deletion metadata for the first deleting segment, or None."""
    if not isinstance(command, str) or not command.strip() or len(command) > 20000:
        return None
    try:
        segments = list(_segments(command))
    except ValueError:  # unbalanced quotes etc.
        return None
    found = []
    for words in segments:
        words = _strip_wrappers(words)
        if not words:
            continue
        head = posixpath.basename(words[0])
        if head == "xargs":
            words = _strip_wrappers(words[1:])
            while words and words[0].startswith("-"):
                words = words[1:]
            if words and posixpath.basename(words[0]) in DELETE_COMMANDS:
                # Targets come from the previous command: unknown count and location, treated like a pattern.
                found.append(dict(_describe([], cwd, posixpath.basename(words[0]), False, False), wildcard=True))
            continue
        if head in DELETE_COMMANDS:
            result = _rm_like(words, cwd)
        elif head == "find":
            result = _find(words, cwd)
        elif head == "git":
            result = _git_clean(words, cwd)
        else:
            result = None
        if result:
            found.append(result)
    if not found:
        return None
    if len(found) == 1:
        return found[0]
    merged = found[0]
    for extra in found[1:]:
        merged = {
            "via": merged["via"] if merged["via"] == extra["via"] else "multiple",
            "count": merged["count"] + extra["count"],
            "names": (merged["names"] + extra["names"])[:MAX_NAMES],
            "folders": list(dict.fromkeys(merged["folders"] + extra["folders"]))[:MAX_NAMES],
            "categories": sorted(set(merged["categories"]) | set(extra["categories"])),
            "file_types": sorted(set(merged["file_types"]) | set(extra["file_types"])),
            "recursive": merged["recursive"] or extra["recursive"],
            "force": merged["force"] or extra["force"],
            "wildcard": merged["wildcard"] or extra["wildcard"],
            "sensitive": merged["sensitive"] or extra["sensitive"],
        }
    return merged


UNRESOLVABLE = re.compile(r"[*?\[$`]")


def local_targets(command, cwd=""):
    """Explicit paths a command deletes, resolved on this machine and never sent anywhere.

    Used only to check, after the command, whether the files are really gone (a command can "fail"
    because of a later step such as `ls` even though the deletion worked). Returns None whenever the
    targets can't be known exactly (patterns, variables, find, xargs, git clean, ambiguous cd).
    """
    if not isinstance(command, str) or not command.strip() or len(command) > 20000:
        return None
    try:
        segments = list(_segments(command))
    except ValueError:
        return None
    here, paths = cwd or "", []
    for words in segments:
        words = _strip_wrappers(words)
        if not words:
            continue
        head = posixpath.basename(words[0])
        if head == "cd":
            if len(words) != 2 or UNRESOLVABLE.search(words[1]) or words[1] == "-":
                return None
            here = posixpath.normpath(posixpath.join(here, os.path.expanduser(words[1])))
        elif head in ("find", "xargs") or (head == "git" and "clean" in words[1:2]):
            return None
        elif head in DELETE_COMMANDS:
            end_of_flags = False
            for arg in words[1:]:
                if not end_of_flags and arg == "--":
                    end_of_flags = True
                elif not end_of_flags and arg.startswith("-") and len(arg) > 1:
                    continue
                elif UNRESOLVABLE.search(arg):
                    return None
                else:
                    paths.append(posixpath.normpath(posixpath.join(here, os.path.expanduser(arg))))
    return paths[:50] or None


# ---------------------------------------------------------------- important folders and files (MEE-68)
SCAN_LIMIT = 20000          # entries looked at inside folders being deleted
SCAN_SECONDS = 0.4
GLOB_LIMIT = 1000


def _delete_args(words):
    args, recursive, end_of_flags = [], posixpath.basename(words[0]) == "rmdir", False
    for arg in words[1:]:
        if not end_of_flags and arg == "--":
            end_of_flags = True
        elif not end_of_flags and arg.startswith("--"):
            recursive |= arg in ("--recursive", "--dir")
        elif not end_of_flags and arg.startswith("-") and len(arg) > 1:
            recursive |= any(c in arg for c in "rR")
        else:
            args.append(arg)
    return args, recursive


def _paths(arg, here):
    """The local paths an argument names: a pattern is expanded here; variables and commands can't be known."""
    if "$" in arg or "`" in arg:
        return []
    path = posixpath.normpath(posixpath.join(here, os.path.expanduser(arg)))
    if any(ch in posixpath.basename(path) for ch in "*?["):
        return sorted(glob.glob(path))[:GLOB_LIMIT]
    return [path]


def _folders_above(path):
    return [part for part in posixpath.dirname(path).split("/") if part not in ("", ".")]


def important_kind(command, cwd, important):
    """"folder" or "file" when a deletion touches one of the user's important folders or files, else None.

    Checked on this computer only; nothing but the answer leaves it. Every path a command names counts (patterns are
    expanded here), with every folder above it; deleting a folder recursively also counts what's inside it (looked at
    up to SCAN_LIMIT entries). For find and git clean only the folder they start in is known: important folders work,
    important files can't be matched.
    """
    important = important if isinstance(important, dict) else {}
    files, folders = matching.entries(important.get("files")), matching.entries(important.get("folders"))
    if not (files or folders) or not isinstance(command, str) or not command.strip() or len(command) > 20000:
        return None
    try:
        segments = list(_segments(command))
    except ValueError:
        return None
    here, found, budget = cwd or "", set(), {"left": SCAN_LIMIT, "until": time.monotonic() + SCAN_SECONDS}
    for words in segments:
        words = _strip_wrappers(words)
        if not words:
            continue
        head = posixpath.basename(words[0])
        if head == "cd":
            if len(words) == 2 and words[1] != "-" and not UNRESOLVABLE.search(words[1]):
                here = posixpath.normpath(posixpath.join(here, os.path.expanduser(words[1])))
            continue
        if head in DELETE_COMMANDS:
            args, recursive = _delete_args(words)
            for arg in args:
                for path in _paths(arg, here):
                    if any(matching.any_match(folders, d) for d in _folders_above(path)):
                        found.add("folder")
                    name = posixpath.basename(path)
                    if os.path.isdir(path) and not os.path.islink(path):
                        if matching.any_match(folders, name):
                            found.add("folder")
                        if recursive:
                            found |= _inside(path, files, folders, budget)
                    elif matching.any_match(files, name):
                        found.add("file")
        elif (head == "find" and _find(words, here)) or (head == "git" and _git_clean(words, here)):
            roots = []
            for word in words[1:] if head == "find" else []:
                if word.startswith("-") or word in ("(", ")", "!"):
                    break
                roots.append(word)
            for root in roots[:10] or ["."]:
                for path in _paths(root, here):
                    if any(matching.any_match(folders, part) for part in _folders_above(path) + [posixpath.basename(path)]):
                        found.add("folder")
        if "folder" in found:
            break
    return "folder" if "folder" in found else "file" if "file" in found else None


def _inside(path, files, folders, budget):
    found = set()
    for _, dirs, names in os.walk(path):
        budget["left"] -= len(dirs) + len(names)
        if folders and any(matching.any_match(folders, d) for d in dirs):
            found.add("folder")
            break
        if files and any(matching.any_match(files, n) for n in names):
            found.add("file")
        if budget["left"] <= 0 or time.monotonic() > budget["until"]:
            break
    return found
