"""Describe Google Drive connector calls as metadata, and hide chosen files from Claude (MEE-24). Stdlib only.

Checked before they run: share, trash, move, rename, sharing settings, create, copy, access requests. A Drive
call carries only a file ID, so names and types come from a local cache of earlier Drive results in the same
session (never sent anywhere except the short cleaned name of the file being acted on). Share recipients are
sent as a domain plus a keyed fingerprint, like Gmail. Reads, searches and downloads aren't checked, but files
on the user's Drive Hide list are removed from their results before Claude sees them.

Hide lists (MEE-68): files and folders separately, each entry exact or broad (matching.py). meerk Cloud before
MEE-68 sent "contains" words, which hid files and folders alike, and exact folder names; `lists()` reads both forms.

Other Google connectors (MEE-76): the Hide list also covers the Google Sheets, Docs and Slides connectors, whose
spreadsheet, document and presentation IDs are Drive file IDs. Names are learned from every connector's replies.
A call that names a file Meerk knows is hidden is blocked, a reply that names a hidden file is replaced, and while a
Hide list is set, a call on a file Meerk hasn't seen waits until Claude looks up its name (one step), unless the call
itself returns the name. Files inside a hidden folder count only when Claude has seen that folder in the session (D1).
"""
import json
import re

import matching
from gmail import ADDRESS, fingerprint

TOOL_NAME = re.compile(r"^mcp__(.+)__([A-Za-z0-9_]+)$")
FOLDER = "application/vnd.google-apps.folder"
ROLES = {"reader": "viewer", "commenter": "commenter", "writer": "editor"}
READS = {"search_files": "search", "list_recent_files": "list", "get_file_metadata": "file",
         "read_file_content": "file", "download_file_content": "file", "get_file_permissions": "file",
         "list_file_revisions": "file"}
MAX_CACHE = 3000
NOTICE_SOME = "Meerk hid {n} {what} on the user's Hide list. Don't try to find, open or describe them."
NOTICE_ALL = "Meerk hid this file because it's on the user's Hide list. Don't try to open it another way."
CLEAN = re.compile("[\u0000-\u001f\u007f-\u009f\u00AD\u200B-\u200F\u2028-\u202E\u2060-\u2069\uFEFF]")
APPS = {"sheets": "application/vnd.google-apps.spreadsheet", "docs": "application/vnd.google-apps.document",
        "slides": "application/vnd.google-apps.presentation"}
ID_KEYS = {"drive": ("fileId",), "sheets": ("spreadsheetId",), "docs": ("documentId",), "slides": ("presentationId",)}
REPLY_IDS = ("id", "spreadsheetId", "documentId", "presentationId")
NAMED_READS = {"drive": {"get_file_metadata", "read_file_content"}, "sheets": {"get_spreadsheet"},
               "docs": {"read_doc"}, "slides": {"read_presentation"}}      # their replies carry the file's name
DRIVE_LOOKUP = {"download_file_content", "copy_file"}   # other Drive calls don't show a file's content
READ_PREFIXES = ("get_", "read_", "list_", "search_", "download_", "export_")
WORD = re.compile(r"[A-Za-z0-9_-]{10,}")                # Drive file IDs, also inside links
GOOGLE_HOSTS = ("docs.google.com", "drive.google.com")
NOTICE_LOOKUP = ("Meerk needs this file's name to check it against the user's Hide list. First look it up with Google "
                 "Drive get_file_metadata (fileId \"{id}\", excludeContentSnippets true){alt}, then try again.")
LOOKUP_ALT = {"sheets": " or get_spreadsheet (spreadsheetId \"{id}\", fields [\"properties.title\"])",
              "slides": " or read_presentation (presentationId \"{id}\", fields [\"title\"])",
              "docs": " or read_doc (documentId \"{id}\")"}


def drive_action(tool_name):
    match = TOOL_NAME.match(tool_name) if isinstance(tool_name, str) else None
    if not match or "drive" not in match.group(1).lower():
        return None
    return match.group(2)


def connector(tool_name):
    """("drive" | "sheets" | "docs" | "slides", action) for a Google connector call, else None."""
    match = TOOL_NAME.match(tool_name) if isinstance(tool_name, str) else None
    if not match:
        return None
    server = match.group(1).lower()
    if "drive" in server:
        return "drive", match.group(2)
    if "google" in server:
        for app in ("sheets", "docs", "slides"):
            if app in server:
                return app, match.group(2)
    return None


def short_name(value):
    if not isinstance(value, str):
        return None
    text = " ".join(CLEAN.sub(" ", value).split())[:80]
    return text or None


def file_type(mime):
    mime = mime if isinstance(mime, str) else ""
    if mime == FOLDER:
        return "folder_or_unknown"
    if mime.startswith("image/") or mime == "application/vnd.google-apps.drawing":
        return "image"
    if mime.startswith(("video/", "audio/")):
        return "media"
    if any(k in mime for k in ("document", "spreadsheet", "presentation", "pdf", "text/", "msword", "officedocument")):
        return "document"
    if any(k in mime for k in ("zip", "x-tar", "gzip", "x-7z", "rar")):
        return "archive"
    return "other" if mime else "folder_or_unknown"


# ---------------------------------------------------------------- local cache of what Claude has seen
def _items(data):
    """File records in a Drive result: {"files": [...]} lists or a single file object."""
    if isinstance(data, dict):
        if isinstance(data.get("files"), list):
            return [f for f in data["files"] if isinstance(f, dict)]
        if isinstance(data.get("id"), str) and ("title" in data or "mimeType" in data):
            return [data]
    return []


def _blocks(tool_response):
    blocks = tool_response if isinstance(tool_response, list) else (
        tool_response.get("content") if isinstance(tool_response, dict) else None)
    return blocks if isinstance(blocks, list) else None


def _json_blocks(tool_response):
    out = []
    for block in _blocks(tool_response) or []:
        if isinstance(block, dict) and block.get("type") == "text" and isinstance(block.get("text"), str):
            try:
                out.append(json.loads(block["text"]))
            except ValueError:
                pass
    return out


def _payloads(tool_response):
    """JSON objects in a connector reply: text blocks, or the reply itself when it's already structured."""
    if isinstance(tool_response, str):
        try:
            tool_response = json.loads(tool_response)
        except ValueError:
            return []
        return [tool_response] if isinstance(tool_response, dict) else []
    if _blocks(tool_response) is None:
        return [tool_response] if isinstance(tool_response, dict) else []
    return [d for d in _json_blocks(tool_response) if isinstance(d, dict)]


def _ids(app, tool_input):
    """The file IDs a call works on: fileId, spreadsheetId, documentId or presentationId."""
    tool_input = tool_input if isinstance(tool_input, dict) else {}
    return [tool_input[k][:100] for k in ID_KEYS.get(app, ()) if isinstance(tool_input.get(k), str) and tool_input[k].strip()]


def _record(data, app, asked):
    """(id, [title, mimeType, parentId]) for a reply about one file from any Google connector, or None.

    Sheets wraps its reply as {"content": {...}}; a Drive read by ID returns the name without the ID."""
    if not isinstance(data, dict) or isinstance(data.get("files"), list):
        return None
    inner = data["content"] if isinstance(data.get("content"), dict) else data
    key = next((k for k in REPLY_IDS if isinstance(inner.get(k), str) and inner[k]), None)
    fid = inner[key] if key else asked
    props = inner.get("properties") if isinstance(inner.get("properties"), dict) else {}
    title = inner.get("title") if isinstance(inner.get("title"), str) else props.get("title")
    title = title if isinstance(title, str) else ""
    mime = inner.get("mimeType") if isinstance(inner.get("mimeType"), str) else APPS.get(app, "")
    if not fid or not (title or (key == "id" and "mimeType" in inner)):
        return None
    return fid[:100], [title[:200], mime[:100], str(inner.get("parentId") or "")[:100]]


def _known(cache, fid):
    entry = cache.get(fid)
    return bool(entry and entry[0])


def learn(cache, tool_response, tool_name=None, tool_input=None):
    """Remember id -> [title, mimeType, parentId] from a Google connector reply (in place). Returns the cache."""
    app = (connector(tool_name) or ("drive", ""))[0] if tool_name else "drive"
    asked = _ids(app, tool_input)
    asked = asked[0] if len(asked) == 1 else None
    found = []
    for data in _payloads(tool_response):
        if isinstance(data.get("files"), list):
            found += [(f["id"][:100], [str(f.get("title") or "")[:200], str(f.get("mimeType") or "")[:100],
                                       str(f.get("parentId") or "")[:100]]) for f in _items(data)]
        else:
            record = _record(data, app, asked)
            found += [record] if record else []
    for fid, (title, mime, parent) in found:
        old = cache.pop(fid, None) or ["", "", ""]
        cache[fid] = [title or old[0], mime or old[1], parent or old[2]]
    while len(cache) > MAX_CACHE:
        cache.pop(next(iter(cache)))
    return cache


# ---------------------------------------------------------------- describing actions
def _share(token, tool_input):
    share = {"role": ROLES.get(tool_input.get("role"), "viewer"), "expires": bool(tool_input.get("expirationTime"))}
    if tool_input.get("permissionId") == "anyoneWithLink":
        share["target"] = "public"
    elif isinstance(tool_input.get("emailAddress"), str):
        hits = ADDRESS.findall(tool_input["emailAddress"])
        address = (hits[0] if hits else tool_input["emailAddress"]).strip().lower()
        domain = re.sub(r"[^a-z0-9.-]", "", address.rsplit("@", 1)[1])[:100] if "@" in address else ""
        share["target"] = "person"
        share["recipients"] = [{"d": domain, "a": fingerprint(token, address)}]
    elif tool_input.get("chatSpaceId"):
        share["target"] = "chat"
    else:
        share["target"] = "audience"
    return share


def describe(token, tool_name, tool_input, cache):
    """Return (action_type, target) for a Drive change Meerk checks, or None (reads and cosmetic updates)."""
    short = drive_action(tool_name)
    tool_input = tool_input if isinstance(tool_input, dict) else {}
    if short == "share_file":
        kind = "share"
    elif short == "trash_file":
        kind = "trash"
    elif short == "update_file":
        loosens = tool_input.get("writersCanShare") is True or tool_input.get("inheritedPermissionsDisabled") is False \
            or tool_input.get("readOnly") is False or isinstance(tool_input.get("downloadRestriction"), dict)
        if loosens or tool_input.get("readOnly") is True or tool_input.get("inheritedPermissionsDisabled") is True:
            kind = "settings"
        elif tool_input.get("parentId"):
            kind = "move"
        elif tool_input.get("title"):
            kind = "rename"
        else:
            return None        # star, colour, description: nothing worth a check
    elif short == "create_file":
        kind = "create"
    elif short == "copy_file":
        kind = "copy"
    elif short == "request_access":
        kind = "request"
    else:
        return None
    target = {"kind": kind}
    if kind == "create":
        mime = tool_input.get("contentMimeType") or tool_input.get("mimeType") or ""
        target["file"] = {"name": short_name(tool_input.get("title")), "type": file_type(mime),
                          "folder": mime == FOLDER, "known": True}
    else:
        known = cache.get(str(tool_input.get("fileId", ""))[:100])
        target["file"] = {"name": short_name(known[0]) if known else None,
                          "type": file_type(known[1]) if known else "folder_or_unknown",
                          "folder": bool(known and known[1] == FOLDER), "known": bool(known)}
    target["file"] = {k: v for k, v in target["file"].items() if v is not None}
    if kind == "share":
        target["share"] = _share(token, tool_input)
    elif kind == "request":
        target["share"] = {"role": ROLES.get(tool_input.get("role"), "viewer")}
    elif kind == "settings":
        target["reshare_on"] = tool_input.get("writersCanShare") is True
        target["loosens"] = loosens
    elif kind == "rename":
        target["new_name"] = short_name(tool_input.get("title"))
    return "drive_" + kind, {k: v for k, v in target.items() if v is not None}


# ---------------------------------------------------------------- Drive Hide list
def lists(hide):
    """{"files": [...], "folders": [...]} entries from either form of the Hide list."""
    hide = hide if isinstance(hide, dict) else {}
    if "files" in hide or ("folders" in hide and any(isinstance(x, dict) for x in hide.get("folders") or [])):
        return {"files": matching.entries(hide.get("files")), "folders": matching.entries(hide.get("folders"))}
    words = [{"name": w, "broad": True} for w in hide.get("names") or [] if isinstance(w, str) and w.strip()]
    folders = [{"name": f, "broad": False} for f in hide.get("folders") or [] if isinstance(f, str) and f.strip()]
    return {"files": words, "folders": words + folders}


def _named(title, mime, hide):
    return matching.any_match(hide["folders"] if mime == FOLDER else hide["files"], title)


def hidden_ids(cache, hide):
    """IDs of files and folders on the Hide list, from what Claude has seen this session."""
    hide = lists(hide)
    hidden = {fid for fid, (title, mime, _) in cache.items() if _named(title, mime, hide)}
    changed = True
    while changed:                       # everything inside a hidden folder, as deep as Claude has listed
        changed = False
        for fid, (_, _, parent) in cache.items():
            if fid not in hidden and parent and parent in hidden:
                hidden.add(fid)
                changed = True
    return hidden


def _is_hidden(item, hidden, hide):
    return item.get("id") in hidden or item.get("parentId") in hidden or \
        _named(str(item.get("title", "")), str(item.get("mimeType", "")), hide)


def _strings(value, out, depth=0):
    if len(out) >= 500 or depth > 6:
        return out
    if isinstance(value, str):
        out.append(value[:20000])
    elif isinstance(value, dict):
        for item in value.values():
            _strings(item, out, depth + 1)
    elif isinstance(value, list):
        for item in value:
            _strings(item, out, depth + 1)
    return out


def _words(strings):
    return {word for text in strings for word in WORD.findall(text)}


def _whole(tool_response, notice):
    """The whole reply replaced by one notice, in the reply's own shape."""
    text = json.dumps({"meerkNotice": notice})
    if isinstance(tool_response, str):
        return text
    block = {"type": "text", "text": text}
    return [block] if isinstance(tool_response, list) else {"content": [block]}


def _is_read(app, action):
    return action in READS if app == "drive" else action.startswith(READ_PREFIXES)


def _hide_listing(tool_response, hidden, hide):
    """Drive searches and lists: remove hidden files and keep the rest. (replacement, count) or None."""
    blocks, count, out = _blocks(tool_response), 0, []
    for block in blocks or []:
        data = None
        if isinstance(block, dict) and block.get("type") == "text" and isinstance(block.get("text"), str):
            try:
                data = json.loads(block["text"])
            except ValueError:
                pass
        if isinstance(data, dict) and isinstance(data.get("files"), list):
            kept = [f for f in data["files"] if not (isinstance(f, dict) and _is_hidden(f, hidden, hide))]
            gone = len(data["files"]) - len(kept)
            if gone:
                count += gone
                what = "file" if gone == 1 else "files"
                data = {"meerkNotice": NOTICE_SOME.format(n=gone, what=what), **dict(data, files=kept)}
                out.append(dict(block, text=json.dumps(data)))
                continue
        out.append(block)
    if not count:
        return None
    return (out if isinstance(tool_response, list) else dict(tool_response, content=out)), count


def hide_read(tool_name, tool_input, tool_response, cache, hide):
    """Return (replacement, hidden_count, scope) if a Google connector read showed hidden files, else None.

    Drive searches and lists keep the files that aren't hidden. A reply about one hidden file is replaced whole,
    whichever connector read it (MEE-76)."""
    found = connector(tool_name)
    hide = lists(hide)
    if found is None or not _is_read(*found) or not (hide["files"] or hide["folders"]):
        return None
    app, action = found
    hidden = hidden_ids(cache, hide)
    payloads = _payloads(tool_response)
    if app == "drive" and any(isinstance(d.get("files"), list) for d in payloads):
        listed = _hide_listing(tool_response, hidden, hide)
        return (listed[0], listed[1], READS[action]) if listed else None
    asked = _ids(app, tool_input)
    one = asked[0] if len(asked) == 1 else None
    records = [r for r in (_record(d, app, one) for d in payloads) if r]
    if set(asked) & hidden or any(fid in hidden or meta[2] in hidden or _named(meta[0], meta[1], hide)
                                  for fid, meta in records):
        return _whole(tool_response, NOTICE_ALL), 1, READS.get(action, "file") if app == "drive" else "file"
    return None


def touches_hidden(tool_name, tool_input, cache, hide):
    """True if a Google connector call names a file or folder on the Hide list (open, edit, share, copy, move...).

    Every ID in the call counts, including the source and destination of a copy and IDs inside links."""
    if connector(tool_name) is None or not isinstance(tool_input, dict):
        return False
    hide = lists(hide)
    if not (hide["files"] or hide["folders"]):
        return False
    named = {v[:100] for k, v in tool_input.items() if isinstance(k, str) and k.endswith("Id") and isinstance(v, str)}
    return bool((named | _words(_strings(tool_input, []))) & hidden_ids(cache, hide))


def needs_lookup(tool_name, tool_input, cache, hide):
    """The ID of a file Meerk hasn't seen that this call works on, while a Hide list is set; else None.

    Reads whose replies carry the file's name run and are checked afterwards, and so do Drive calls other than
    downloads and copies, which don't show a file's content."""
    found = connector(tool_name)
    hide = lists(hide)
    if found is None or not (hide["files"] or hide["folders"]):
        return None
    app, action = found
    if action in NAMED_READS[app] or (app == "drive" and action not in DRIVE_LOOKUP):
        return None
    return next((fid for fid in _ids(app, tool_input) if not _known(cache, fid)), None)


def lookup_notice(tool_name, fid):
    app = (connector(tool_name) or ("drive", ""))[0]
    fid = re.sub(r"[^A-Za-z0-9_-]", "", str(fid))[:100]
    return NOTICE_LOOKUP.format(id=fid, alt=LOOKUP_ALT.get(app, "").format(id=fid))


def lookup_reply(tool_name, tool_input, tool_response, cache, hide):
    """A replacement asking Claude to look up the file's name first, when a read of a file Meerk hasn't seen came
    back without it (a spreadsheet read limited to some fields, say) while a Hide list is set; else None."""
    found = connector(tool_name)
    hide = lists(hide)
    if found is None or not (hide["files"] or hide["folders"]):
        return None
    app, action = found
    if action not in NAMED_READS[app] or action == "get_file_metadata":      # the look-up itself never loops
        return None
    fid = next((f for f in _ids(app, tool_input) if not _known(cache, f)), None)
    return _whole(tool_response, lookup_notice(tool_name, fid)) if fid else None


def opens_hidden_link(tool_input, cache, hide):
    """True if a Chrome call opens a Google Docs or Drive link to a file Meerk knows is hidden (MEE-76, D2)."""
    hide = lists(hide)
    if not (hide["files"] or hide["folders"]):
        return False
    links = [t for t in _strings(tool_input, []) if any(host in t.lower() for host in GOOGLE_HOSTS)]
    return bool(links) and bool(_words(links) & hidden_ids(cache, hide))
