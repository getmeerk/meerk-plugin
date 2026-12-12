"""Describe Claude in Chrome actions as metadata, on the user's side (MEE-25). Stdlib only.

What leaves the machine for a browser action: the kind (visit, click, key, type, fill, script, upload), the site's
domain, a short cleaned button name or Claude's one-line description of the click, the intent it suggests (submit,
buy, send, delete, post), whether typed text looks like a password, card number or API key (checked here), and for
uploads the number and category of files, and the domains of every site the action touches. Never typed text,
page content, scripts or full URLs.

Context comes from a per-session local cache of earlier Chrome results: every result ends with a "Tab Context" block
(tab ID, title, URL), and find/read_page results name the page's elements (ref_12 button "Place order").
Reads (page text, screenshots, find, tabs) aren't checked and send nothing.
"""
import re
from urllib.parse import urlsplit

from installs import file_kind

TOOL_NAME = re.compile(r"^mcp__(.+)__([A-Za-z0-9_]+)$")
TAB_LINE = re.compile(r'tabId\s+(\d+):\s+"(.*?)"\s+\("([^"\s]*)"\)')
REF_LINE = re.compile(r'\b(ref_\d{1,6})\s+([a-z-]{2,20})\s+"([^"\n]{1,120})"')
CLEAN = re.compile("[\u0000-\u001f\u007f-\u009f\u00AD\u200B-\u200F\u2028-\u202E\u2060-\u2069\uFEFF\"`<>{}\\[\\]\\\\|$*~^=]")
CLICKS = {"left_click", "right_click", "double_click", "triple_click", "left_click_drag"}
INTENTS = (
    ("buy", re.compile(r"\b(buy|purchase|place (your |the )?order|order now|check ?out|pay|payment|subscribe|add to (cart|basket)|"
                       r"confirm (order|purchase|payment)|book now|donate)\b", re.I)),
    ("delete", re.compile(r"\b(delete|remove|erase|discard|cancel (my |the )?(account|subscription|order)|close (my )?account|"
                          r"deactivate|unsubscribe)\b", re.I)),
    ("send", re.compile(r"\b(send|reply|forward|share|invite)\b", re.I)),
    ("post", re.compile(r"\b(post|publish|tweet|comment)\b", re.I)),
    ("submit", re.compile(r"\b(submit|sign up|register|confirm|save( changes)?|apply|update (settings|profile|password))\b", re.I)),
)
NOT_RISKY = re.compile(r"\b(search|filter|sort|log ?in|sign ?in|next page|previous page|menu|tab)\b", re.I)
API_KEY = re.compile(r"(\b(sk|pk|rk)_(live|test)_[A-Za-z0-9]{10,}|\bsk-[A-Za-z0-9_-]{20,}|\bAKIA[0-9A-Z]{16}\b|"
                     r"\bgh[pousr]_[A-Za-z0-9]{30,}|\bxox[abprs]-[A-Za-z0-9-]{10,}|\bAIza[0-9A-Za-z_-]{30,}|"
                     r"^(?=[^\s]*[A-Za-z])(?=[^\s]*\d)[A-Za-z0-9_\-]{32,}$)")
PASSWORD_HINT = re.compile(r"\b(password|passcode|passphrase|pin|secret|2fa|otp|one[- ]time code)\b", re.I)
MAX_TABS, MAX_REFS = 200, 2000
RANK = {"script": 0, "upload": 1, "secret": 2, "buy": 3, "delete": 3, "send": 4, "post": 4, "submit": 4,
        "fill": 5, "type": 6, "click": 7, "key": 7, "visit": 8}


def browser_action(tool_name):
    match = TOOL_NAME.match(tool_name) if isinstance(tool_name, str) else None
    if not match or not re.search(r"chrome|browser", match.group(1), re.I):
        return None
    return match.group(2)


def domain_of(url):
    if not isinstance(url, str) or not url.strip() or url.strip() in ("back", "forward"):
        return None
    try:
        text = url.strip()
        host = urlsplit(text if "://" in text else "https://" + text).hostname or ""
    except ValueError:
        return None
    host = re.sub(r"[^a-z0-9.-]", "", host.lower())[:100]
    return host or None


def short(text, limit=80):
    if not isinstance(text, str):
        return None
    cleaned = " ".join(CLEAN.sub(" ", text).split())[:limit]
    return cleaned or None


def intent_of(*texts):
    words = " ".join(t for t in texts if isinstance(t, str))
    if not words or NOT_RISKY.search(words) and not re.search(r"\b(buy|pay|delete|send|post|order)\b", words, re.I):
        return None
    for name, pattern in INTENTS:
        if pattern.search(words):
            return name
    return None


def _luhn(digits):
    total, flip = 0, False
    for ch in reversed(digits):
        d = int(ch)
        if flip:
            d = d * 2 - 9 if d > 4 else d * 2
        total, flip = total + d, not flip
    return total % 10 == 0


def secret_kind(text, *hints):
    """'card', 'api_key', 'password' or None. Runs locally; the text itself is never sent."""
    if not isinstance(text, str) or not text.strip():
        return None
    compact = re.sub(r"[\s-]", "", text)
    if compact.isdigit() and 13 <= len(compact) <= 19 and _luhn(compact):
        return "card"
    if API_KEY.search(text.strip()):
        return "api_key"
    if any(isinstance(h, str) and PASSWORD_HINT.search(h) for h in hints):
        return "password"
    return None


# ---------------------------------------------------------------- local cache of what Claude has seen
def learn(cache, tool_input, tool_response):
    """Remember tab -> [domain, title] and element refs -> names from a Chrome result (in place)."""
    tabs, refs = cache.setdefault("tabs", {}), cache.setdefault("refs", {})
    tab = str((tool_input or {}).get("tabId", "")) if isinstance(tool_input, dict) else ""
    blocks = tool_response if isinstance(tool_response, list) else (
        tool_response.get("content") if isinstance(tool_response, dict) else None)
    for block in blocks if isinstance(blocks, list) else []:
        text = block.get("text") if isinstance(block, dict) and block.get("type") == "text" else None
        if not isinstance(text, str):
            continue
        for tab_id, title, url in TAB_LINE.findall(text):
            tabs[tab_id] = [domain_of(url) or "", short(title, 80) or ""]
        if tab:
            for ref, role, name in REF_LINE.findall(text):
                refs[f"{tab}:{ref}"] = [role, short(name, 80) or ""]
    while len(tabs) > MAX_TABS:
        tabs.pop(next(iter(tabs)))
    while len(refs) > MAX_REFS:
        refs.pop(next(iter(refs)))
    return cache


# ---------------------------------------------------------------- describing actions
def _site(cache, tool_input):
    known = (cache.get("tabs") or {}).get(str(tool_input.get("tabId", "")))
    return known[0] if known and known[0] else None


def _element(cache, tool_input, ref):
    return (cache.get("refs") or {}).get(f"{tool_input.get('tabId', '')}:{ref}") if ref else None


def _one(short_name, tool_input, cache):
    tool_input = tool_input if isinstance(tool_input, dict) else {}
    site = _site(cache, tool_input)
    if short_name == "navigate":
        domain = domain_of(tool_input.get("url"))
        return ("browser_visit", {"kind": "visit", "domain": domain}) if domain else None
    if short_name == "computer":
        action = tool_input.get("action")
        summary = tool_input.get("action_summary")
        if action in CLICKS:
            element = _element(cache, tool_input, tool_input.get("ref"))
            name = element[1] if element and element[1] else None
            label = short(name or summary)
            by = "ref" if name else "summary" if summary else "coordinate"
            return "browser_click", {"kind": "click", "domain": site, "label": label,
                                     "intent": intent_of(name, summary), "by": by}
        if action == "type":
            secret = secret_kind(tool_input.get("text"), summary)
            return "browser_type", {"kind": "type", "domain": site, "label": short(summary), "sensitive": secret,
                                    "by": "summary" if summary else None}
        if action == "key":
            key = str(tool_input.get("text") or "")
            if not re.fullmatch(r"(?i)(enter|return|kp_enter)", key.strip()):
                return None        # arrows, tabs and shortcuts aren't checked
            return "browser_key", {"kind": "key", "domain": site, "label": short(summary) or "Enter",
                                   "intent": intent_of(summary) or "submit", "by": "summary" if summary else None}
        return None                # screenshots, scrolling, waiting, hovering, zooming
    if short_name == "form_input":
        element = _element(cache, tool_input, tool_input.get("ref"))
        name = element[1] if element else None
        value = tool_input.get("value")
        secret = secret_kind(value, name) if isinstance(value, str) else None
        return "browser_fill", {"kind": "fill", "domain": site, "label": short(name), "sensitive": secret,
                                "by": "ref" if name else None}
    if short_name in ("javascript_tool", "javascript_exec"):
        return "browser_script", {"kind": "script", "domain": site}
    if short_name in ("file_upload", "upload_image"):
        paths = tool_input.get("paths") or tool_input.get("files") or []
        paths = paths if isinstance(paths, list) else [paths]
        first = paths[0] if paths else None
        name = first.get("name") if isinstance(first, dict) else first
        return "browser_upload", {"kind": "upload", "domain": site, "count": max(len(paths), 1),
                                  "file_kind": file_kind(name) if name else "unknown"}
    return None


def _rank(found):
    action, target = found
    key = "secret" if target.get("sensitive") else target.get("intent") or target["kind"]
    return RANK.get(key, 9)


def describe(tool_name, tool_input, cache):
    """Return (action_type, target) for a Chrome action Meerk checks, or None (reads and harmless actions)."""
    short_name = browser_action(tool_name)
    if short_name is None:
        return None
    if short_name == "browser_batch":
        actions = (tool_input or {}).get("actions") if isinstance(tool_input, dict) else None
        found = [f for f in (_one(a.get("name"), a.get("input"), cache) for a in actions or [] if isinstance(a, dict)) if f]
        if not found:
            return None
        action, target = min(found, key=_rank)
        target = dict(target, steps=min(len(actions), 50))
        # MEE-68: a secret typed in any step is reported, even when another step (a page script) is riskier.
        secret = next((t["sensitive"] for _, t in found if t.get("sensitive")), None)
        if secret and not target.get("sensitive"):
            target["sensitive"] = secret
    else:
        result = _one(short_name, tool_input, cache)
        if result is None:
            return None
        found = [result]
        action, target = result
    # MEE-68: every site the action touches (a batch can move between sites) and whether a step's site is unknown,
    # so a trusted website is skipped only when all of them are trusted.
    target = dict(target, domains=sorted({t["domain"] for _, t in found if t.get("domain")})[:20],
                  unknown_domain=any(not t.get("domain") for _, t in found))
    return action, {k: v for k, v in target.items() if v is not None}
