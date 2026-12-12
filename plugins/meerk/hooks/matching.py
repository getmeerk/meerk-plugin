"""Exact or broad name matching on the user's side (MEE-68). Stdlib only.

The same rules as meerk Cloud's public.meerk_name_matches: letter case and extra spaces don't matter and accents
are normalised. Broad: the name contains the entry. Exact: the same name, and an entry without an extension also
matches that name with any extension ("Contract" matches "Contract.pdf", "Contract.pdf" matches only itself).
"""
import re
import unicodedata

EXTENSION = re.compile(r"\.[^. ]{1,10}$")


def clean(name):
    return unicodedata.normalize("NFC", " ".join(str(name or "").split())).lower()


def matches(entry, name):
    want, have = clean(entry.get("name")), clean(name)
    if not want or not have:
        return False
    if entry.get("broad") is True:
        return want in have
    return have == want or (not EXTENSION.search(want) and EXTENSION.sub("", have) == want)


def any_match(entries, name):
    return any(matches(e, name) for e in entries)


def entries(raw, limit=100):
    """Valid {"name", "broad"} entries from a server reply; anything else is dropped (fail-open)."""
    if not isinstance(raw, list):
        return []
    return [{"name": e["name"][:100], "broad": e.get("broad") is True} for e in raw[:limit]
            if isinstance(e, dict) and isinstance(e.get("name"), str) and e["name"].strip()]
