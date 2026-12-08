"""Describe a Gmail connector call as metadata (MEE-23). Standard library only.

What leaves the user's side for a Gmail action: the action, the recipients' domains, a fingerprint of each
recipient address (keyed with the installation token, so it can only be compared, not read), BCC/reply-all
flags, attachment count and file types, and the subject (cleaned, at most 80 characters). Message bodies,
attachment contents and plain addresses are never sent. Reads and searches aren't checked (None).
"""
import hashlib
import json
import re

from deletion import _file_type  # same file-type categories as deletions

# Cowork names connector tools mcp__<server>__<tool>; the Gmail server's name contains "gmail".
TOOL_NAME = re.compile(r"^mcp__(.+)__([A-Za-z0-9_]+)$")
ACTIONS = {
    "send_message": ("send", None), "reply": ("reply", None), "forward": ("forward", None),
    "create_draft": ("draft", None), "update_draft": ("draft", None),
    "trash_message": ("trash", "message"), "trash_thread": ("trash", "thread"),
    "mark_message_spam": ("spam", "message"), "mark_thread_spam": ("spam", "thread"),
    "delete_draft": ("delete", "draft"), "delete_label": ("delete", "label"),
}
MAX_RECIPIENTS = 40
ADDRESS = re.compile(r"[^\s<>\"',;()]+@[^\s<>\"',;()]+")
INVISIBLE = re.compile("[\u0000-\u001f\u007f-\u009f\u00AD\u200B-\u200F\u2028-\u202E\u2060-\u2069\uFEFF]")


def gmail_action(tool_name):
    """The Gmail tool's short name (e.g. "send_message") if this is a Gmail connector call, else None."""
    match = TOOL_NAME.match(tool_name or "") if isinstance(tool_name, str) else None
    if not match or "gmail" not in match.group(1).lower():
        return None
    return match.group(2)


def fingerprint(token, address):
    return hashlib.sha256(f"{token}:email:{address.strip().lower()}".encode()).hexdigest()[:32]


def _addresses(value):
    if isinstance(value, str):
        value = [value]
    if not isinstance(value, list):
        return []
    found = []
    for item in value:
        if isinstance(item, str):
            hits = ADDRESS.findall(item)
            found.extend(hits if hits else ([item.strip()] if item.strip() else []))
    return found


def _recipients(token, tool_input):
    seen, listed, total = set(), [], 0
    for field in ("to", "cc", "bcc"):
        for address in _addresses(tool_input.get(field)):
            key = address.strip().lower()
            if key in seen:
                continue
            seen.add(key)
            total += 1
            if len(listed) < MAX_RECIPIENTS:
                domain = key.rsplit("@", 1)[1] if "@" in key else ""
                listed.append({"d": re.sub(r"[^a-z0-9.-]", "", domain)[:100], "a": fingerprint(token, key),
                               "bcc": field == "bcc"})
    return listed, total


def clean_subject(value):
    if not isinstance(value, str):
        return None
    text = " ".join(INVISIBLE.sub(" ", value).split())[:80]
    return text or None


def _attachments(value):
    if not isinstance(value, list):
        return 0, []
    items = [a for a in value if isinstance(a, dict)][:100]
    types = sorted({_file_type(a["filename"]) for a in items if isinstance(a.get("filename"), str) and a["filename"]})
    return len(items), types[:9]


def describe(token, tool_name, tool_input):
    """Return (action_type, target) for a Gmail action Meerk checks, or None (reads, labels, anything else)."""
    short = gmail_action(tool_name)
    if short not in ACTIONS:
        return None
    kind, obj = ACTIONS[short]
    tool_input = tool_input if isinstance(tool_input, dict) else {}
    target = {"kind": kind}
    if obj:
        target["object"] = obj
    if kind in ("send", "reply", "forward", "draft"):
        recipients, total = _recipients(token, tool_input)
        given = {f: bool(_addresses(tool_input.get(f))) for f in ("to", "cc", "bcc")}
        reply_all = tool_input.get("replyAll") is True
        if kind == "send":
            from_draft = bool(tool_input.get("draftId")) and not any(given.values())
            known = not from_draft
            target["from_draft"] = from_draft
        elif kind == "reply":
            # Replies go to the original sender (and, with reply-all, everyone on the thread) unless overridden.
            known = given["to"] and (not reply_all or given["cc"])
            target["reply_all"] = reply_all
        elif kind == "forward":
            known = True
        else:  # draft: update_draft keeps the existing recipients unless "to" is given
            known = short == "create_draft" or given["to"]
        count, types = _attachments(tool_input.get("attachments"))
        target.update({"recipients": recipients, "total": total, "recipients_known": bool(known),
                       "attachments": count, "attachment_types": types})
        subject = clean_subject(tool_input.get("subject")) if kind in ("send", "draft") else None
        if subject and not target.get("from_draft"):
            target["subject"] = subject
    return "email_" + kind, target


# ---------------------------------------------------------------- Hide list (MEE-23 step 2)
# After a Gmail read, conversations and emails from senders on the user's Hide list are removed before Claude
# sees the result. The Hide list arrives as keyed fingerprints; senders are fingerprinted here, in Cowork.
READS = {"search_threads": "search", "get_thread": "thread", "get_message": "message"}
OPENS = ("get_thread", "get_message", "download_gmail_attachment", "reply", "forward")
HIDE = object()
NOTICE_SOME = ("Meerk hid {n} {what} from senders on the user's Hide list. Don't try to find, open or "
               "describe them.")
NOTICE_ALL = ("Meerk hid this email because it's from a sender on the user's Hide list. Don't try to open it "
              "another way.")


def sender_fingerprints(token, sender):
    """The sender's address, its domain and each parent domain, as fingerprints."""
    hits = ADDRESS.findall(sender) if isinstance(sender, str) else []
    if not hits:
        return set()
    address = hits[0].strip().lower()
    labels = address.rsplit("@", 1)[1].split(".")
    found = {fingerprint(token, address)}
    for i in range(len(labels) - 1):
        found.add(fingerprint(token, "domain:" + ".".join(labels[i:])))
    return found


def _sender(message):
    for key in ("sender", "from", "From"):
        if isinstance(message.get(key), str):
            return message[key]
    headers = message.get("headers")
    if not isinstance(headers, list) and isinstance(message.get("payload"), dict):
        headers = message["payload"].get("headers")
    for header in headers if isinstance(headers, list) else []:
        if isinstance(header, dict) and str(header.get("name", "")).lower() == "from" and isinstance(header.get("value"), str):
            return header["value"]
    return None


def _ids(node, found):
    if isinstance(node, dict):
        for key in ("id", "threadId", "messageId"):
            if isinstance(node.get(key), str) and 0 < len(node[key]) <= 100:
                found.add(node[key])
        for value in node.values():
            _ids(value, found)
    elif isinstance(node, list):
        for value in node:
            _ids(value, found)


def _hidden(token, node, hide):
    messages = node.get("messages") if isinstance(node.get("messages"), list) else []
    senders = [_sender(node)] + [_sender(m) for m in messages if isinstance(m, dict)]
    return any(sender_fingerprints(token, s) & hide for s in senders if s)


def _filter(token, node, hide, state):
    """Remove every conversation or email from a hidden sender; a whole conversation goes if any email in it does."""
    if isinstance(node, dict):
        if (isinstance(node.get("messages"), list) or _sender(node) is not None) and _hidden(token, node, hide):
            _ids(node, state["ids"])
            state["count"] += 1
            return HIDE
        kept = {}
        for key, value in node.items():
            result = _filter(token, value, hide, state)
            if result is HIDE:
                return HIDE      # e.g. {"message": {...}}: the wrapper goes too
            kept[key] = result
        return kept
    if isinstance(node, list):
        return [r for r in (_filter(token, v, hide, state) for v in node) if r is not HIDE]
    return node


def hide_read(token, tool_name, tool_response, hide):
    """Return (replacement, hidden_count, scope, hidden_ids) if anything was hidden, else None."""
    short = gmail_action(tool_name)
    if short not in READS or not hide:
        return None
    blocks = tool_response if isinstance(tool_response, list) else (
        tool_response.get("content") if isinstance(tool_response, dict) else None)
    if not isinstance(blocks, list):
        return None
    state = {"count": 0, "ids": set()}
    out = []
    for block in blocks:
        if not (isinstance(block, dict) and block.get("type") == "text" and isinstance(block.get("text"), str)):
            out.append(block)
            continue
        try:
            data = json.loads(block["text"])
        except ValueError:
            # Not structured: if any address in it is a hidden sender, hide the whole block.
            if any(sender_fingerprints(token, a) & hide for a in ADDRESS.findall(block["text"])):
                state["count"] += 1
                out.append(dict(block, text=NOTICE_ALL))
            else:
                out.append(block)
            continue
        before = state["count"]
        result = _filter(token, data, hide, state)
        hidden_here = state["count"] - before
        if result is HIDE:
            result = {"meerkNotice": NOTICE_ALL}
        elif hidden_here and isinstance(result, dict):
            what = "conversation" if hidden_here == 1 else "conversations"
            result = {"meerkNotice": NOTICE_SOME.format(n=hidden_here, what=what), **result}
        out.append(dict(block, text=json.dumps(result)) if hidden_here else block)
    if not state["count"]:
        return None
    replacement = out if isinstance(tool_response, list) else dict(tool_response, content=out)
    return replacement, state["count"], READS[short], state["ids"]


def opened_ids(tool_name, tool_input):
    """IDs a Gmail call would open or act on (to stop Claude reaching a hidden email another way)."""
    if gmail_action(tool_name) not in OPENS or not isinstance(tool_input, dict):
        return set()
    return {tool_input[k] for k in ("threadId", "messageId", "id") if isinstance(tool_input.get(k), str)}
