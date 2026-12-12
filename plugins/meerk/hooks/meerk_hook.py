"""Meerk hook for Claude Cowork (command hooks).

Rules this file must keep:
* Cowork only (MEE-86). The account's Plugin also loads in Claude Code, where this hook stops before it reads its
  config, the hook input or anything else: no check, no message, no network and no files written.
* Fail open. Any error, timeout or unexpected reply means no output and exit code 0,
  so Claude continues normally without an extra Meerk prompt.
* Metadata only. Raw commands, file contents, prompts and transcripts are never sent.
  Session and call IDs are pseudonymised with the installation token before sending.
* Only actions Meerk supports reach the network: file deletions in shell commands, Gmail
  sends, replies, forwards, drafts, trash, spam and permanent deletes, and Google Drive shares,
  trash, moves, renames, sharing settings, new files, copies and access requests, and installs and
  downloads (package installs, downloads that save a file, piped scripts, chmod +x, Gmail and Drive
  downloads), and Claude in Chrome actions that change something (clicks, Enter, typing, form fields, page
  scripts, uploads; visits are sent so site rules apply). Every other tool call
  (including Gmail reads and searches) is decided locally in a few milliseconds with no network use.
* An area the user switched off in Settings (File deletions, Gmail, Google Drive or Downloads) isn't sent at all.
  Gmail attachment and Drive file downloads follow the Downloads switch.
* Hide list: after a Gmail read, conversations from senders on the user's Hide list are removed before Claude
  sees the result. Matching happens here against keyed fingerprints; only the number hidden is reported.
* Drive Hide list: files and folders on it are hidden from the Google Drive, Sheets, Docs and Slides connectors, and
  known hidden links don't open in Chrome (MEE-76). Matching happens here; only the number hidden is reported.
"""
import datetime
import hashlib
import json
import os
import platform
import re
import sys
import tempfile
import urllib.error
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from deletion import detect, important_kind, local_targets  # noqa: E402
import matching  # noqa: E402
from gmail import describe as describe_gmail, gmail_action, hide_read, opened_ids  # noqa: E402
import drive  # noqa: E402
import installs  # noqa: E402
import browser  # noqa: E402

TIMEOUT_SECONDS = 3
DECISIONS = ("allow", "deny", "ask")
AREAS = {"files": "file deletions", "gmail": "Gmail actions", "drive": "Google Drive actions",
         "downloads": "downloads", "chrome": "Chrome actions"}   # downloads include installs


# MEE-86 (D8): Meerk protects Claude Cowork only. The entry point names come from Claude Code's own list; the terminal
# sets "cli" (seen Dec 6, 2026). Cowork always sets CLAUDE_CODE_REMOTE, so "no entry point and not remote" is also
# treated as Claude Code. Anything else, including Cowork's own names (remote_cowork, remote_cowork_trigger, local-agent) and
# names we don't know, keeps protecting: a change on Anthropic's side must never leave Cowork unprotected.
CLAUDE_CODE_ENTRIES = frozenset({"cli", "claude-desktop", "claude-desktop-3p", "claude-vscode",
                                 "remote", "remote_desktop", "remote_mobile"})


def in_claude_code(env):
    entry = str(env.get("CLAUDE_CODE_ENTRYPOINT") or "").strip()
    if entry:
        return entry in CLAUDE_CODE_ENTRIES
    return not str(env.get("CLAUDE_CODE_REMOTE") or "").strip()


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # never forward the token elsewhere
        return None


def load_config():
    cfg = json.loads(Path(__file__).with_name("config.json").read_text())
    if not (isinstance(cfg.get("token"), str) and len(cfg["token"]) >= 32 and str(cfg.get("origin", "")).startswith("https://")):
        return None
    return cfg


def pseudonym(cfg, value):
    if not isinstance(value, str) or not value:
        return None
    return hashlib.sha256(f"{cfg['token']}:{value}".encode()).hexdigest()[:32]


def post(cfg, payload, timeout=TIMEOUT_SECONDS):
    """Return (status, body). status is an int HTTP code, 'proxy_blocked', 'timeout' or 'unreachable'."""
    request = urllib.request.Request(cfg["origin"] + "/v1/hook", data=json.dumps(payload).encode(), method="POST",
                                     headers={"Authorization": "Bearer " + cfg["token"], "Content-Type": "application/json"})
    try:
        with urllib.request.build_opener(NoRedirect()).open(request, timeout=timeout) as response:
            return response.status, json.loads(response.read(16384) or b"{}")
    except urllib.error.HTTPError as exc:
        return exc.code, {}
    except Exception as exc:  # proxy refusal, DNS, TLS, timeout, bad JSON
        text = str(exc)
        if "Tunnel connection failed: 403" in text or "403 Forbidden" in text:
            return "proxy_blocked", {}
        if isinstance(exc, TimeoutError) or "timed out" in text.lower():
            return "timeout", {}
        return "unreachable", {}


def _marker(cfg, session_id, kind):
    key = hashlib.sha256(f"{cfg['token']}:{session_id}:{kind}".encode()).hexdigest()[:24]
    return Path(tempfile.gettempdir()) / f"meerk-{key}"


def once_per_session(cfg, session_id, kind):
    """True the first time this (session, kind) pair is seen in this workspace."""
    try:
        fd = os.open(_marker(cfg, session_id, kind), os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        os.close(fd)
        return True
    except OSError:
        return False


def seen(cfg, session_id, kind):
    return _marker(cfg, session_id, kind).exists()


def pending_dir(cfg, session_id):
    key = hashlib.sha256(f"{cfg['token']}:{session_id}:pending".encode()).hexdigest()[:24]
    return Path(tempfile.gettempdir()) / f"meerk-pending-{key}"


def remember(cfg, session_id, call, existing):
    """Locally note a deletion that hasn't completed yet, with the target files that exist right now."""
    try:
        folder = pending_dir(cfg, session_id)
        folder.mkdir(mode=0o700, exist_ok=True)
        fd = os.open(folder / call, os.O_CREAT | os.O_TRUNC | os.O_WRONLY, 0o600)
        with os.fdopen(fd, "w") as handle:
            json.dump(existing, handle)
    except OSError:
        pass


def recall(cfg, session_id, call):
    """Forget a pending deletion; return the files that existed before it (or None if unknown)."""
    path = pending_dir(cfg, session_id) / call
    try:
        existing = json.loads(path.read_text() or "null")
    except (OSError, ValueError):
        existing = None
    try:
        path.unlink()
    except OSError:
        pass
    return [p for p in existing if isinstance(p, str)] if isinstance(existing, list) else None


def take_pending(cfg, session_id, limit=20):
    """Pseudonymised calls that never completed in this session (removed locally once taken)."""
    calls = []
    try:
        for entry in sorted(pending_dir(cfg, session_id).iterdir())[:limit]:
            if re.fullmatch(r"[0-9a-f]{32}", entry.name):
                calls.append(entry.name)
            entry.unlink()
    except OSError:
        pass
    return calls


def _areas_file(cfg, session_id):
    key = hashlib.sha256(f"{cfg['token']}:{session_id}:areas".encode()).hexdigest()[:24]
    return Path(tempfile.gettempdir()) / f"meerk-areas-{key}"


def _words(values, limit=50):
    return [v.strip().lower()[:100] for v in values if isinstance(v, str) and v.strip()][:limit] \
        if isinstance(values, list) else []


def clean_credits(credits):
    """The few credit facts the Plugin needs (MEE-34); anything malformed counts as unknown (not paused)."""
    if not isinstance(credits, dict) or credits.get("state") not in ("ok", "low", "exhausted") \
            or not isinstance(credits.get("enforced"), bool) \
            or not re.fullmatch(r"\d{4}-\d{2}-\d{2}T00:00:00Z", str(credits.get("resets_at", ""))):
        return None
    return {"state": credits["state"], "enforced": credits["enforced"], "resets_at": credits["resets_at"]}


def is_paused(credits):
    credits = clean_credits(credits)
    return bool(credits and credits["enforced"] and credits["state"] == "exhausted")


def _lists(raw):
    """{"files", "folders"} entries (MEE-68), or None when the server didn't send them."""
    if not isinstance(raw, dict):
        return None
    return {"files": matching.entries(raw.get("files")), "folders": matching.entries(raw.get("folders"))}


def version_tuple(version):
    return tuple(int(p) for p in version.split(".")) if isinstance(version, str) and \
        re.fullmatch(r"\d{1,3}\.\d{1,3}\.\d{1,3}", version) else None


def save_areas(cfg, session_id, areas, hide=None, hide_drive=None, credits=None, body=None):
    """Remember the protected areas, the Hide lists, important items, the credit state and what the server reads
    (from the prompt heartbeat)."""
    if not isinstance(areas, dict):
        return
    body = body if isinstance(body, dict) else {}
    state = {k: v for k, v in areas.items() if k in AREAS and isinstance(v, bool)}
    state["credits"] = clean_credits(credits)
    state["hide"] = [h for h in hide if isinstance(h, str) and re.fullmatch(r"[0-9a-f]{32}", h)][:100] \
        if isinstance(hide, list) else []
    hide_drive = hide_drive if isinstance(hide_drive, dict) else {}
    state["hide_drive"] = {"names": _words(hide_drive.get("names")), "folders": _words(hide_drive.get("folders"))}
    state["hide_drive_v2"] = _lists(body.get("hide_drive_v2"))      # MEE-68: exact or broad, files and folders
    state["important"] = _lists(body.get("important"))
    plugin = body.get("plugin") if isinstance(body.get("plugin"), dict) else {}
    state["targets"] = plugin.get("targets") if isinstance(plugin.get("targets"), int) else 1
    state["latest"] = plugin.get("latest") if version_tuple(plugin.get("latest")) else None
    try:
        fd = os.open(_areas_file(cfg, session_id), os.O_CREAT | os.O_TRUNC | os.O_WRONLY, 0o600)
        with os.fdopen(fd, "w") as handle:
            json.dump(state, handle)
    except OSError:
        pass


def paused(cfg, session_id):
    """True while this account's monthly credits are used up (limits on): checks aren't sent at all."""
    try:
        return is_paused(json.loads(_areas_file(cfg, session_id).read_text()).get("credits"))
    except (OSError, ValueError, AttributeError):
        return False


def mark_paused(cfg, session_id, credits):
    """A check came back paused: remember it, so the rest of this thread sends nothing until the next prompt."""
    credits = clean_credits(credits)
    if not credits:
        return
    try:
        path = _areas_file(cfg, session_id)
        state = json.loads(path.read_text()) if path.exists() else {}
        state["credits"] = credits
        fd = os.open(path, os.O_CREAT | os.O_TRUNC | os.O_WRONLY, 0o600)
        with os.fdopen(fd, "w") as handle:
            json.dump(state, handle)
    except (OSError, ValueError):
        pass


def credits_notice(cfg, credits):
    app = cfg.get("app_url", "https://app.getmeerk.com")
    try:
        day = datetime.date.fromisoformat(clean_credits(credits)["resets_at"][:10])
        until = f"until {day:%b} {day.day}"
    except (TypeError, ValueError):
        until = "until next month"
    return (f"Meerk is paused: your monthly credits are used up, so Meerk isn't checking Claude's actions {until}. "
            f"Claude continues with its normal permissions. To turn Meerk back on now, upgrade at {app}.")


def credits_out(cfg, session_id, credits, event):
    """The one notice per thread when credits run out (shown to the user and relayed through Claude)."""
    mark_paused(cfg, session_id, credits)
    if not once_per_session(cfg, session_id, "credits-out"):
        return None
    message = credits_notice(cfg, credits)
    return {"systemMessage": message, "hookSpecificOutput": relay(message, event)}


def hide_list(cfg, session_id):
    try:
        hide = json.loads(_areas_file(cfg, session_id).read_text()).get("hide")
        return set(hide) if isinstance(hide, list) else set()
    except (OSError, ValueError, AttributeError):
        return set()     # unknown: nothing is hidden (fail-open)


def drive_hide(cfg, session_id):
    """The Drive Hide list: the MEE-68 form when the server sent it, else the older words-and-folders form."""
    try:
        state = json.loads(_areas_file(cfg, session_id).read_text())
        if isinstance(state.get("hide_drive_v2"), dict):
            return _lists(state["hide_drive_v2"])
        hide = state.get("hide_drive")
        return {"names": _words(hide.get("names")), "folders": _words(hide.get("folders"))}
    except (OSError, ValueError, AttributeError):
        return {"names": [], "folders": []}     # unknown: nothing is hidden (fail-open)


def _state(cfg, session_id):
    try:
        state = json.loads(_areas_file(cfg, session_id).read_text())
        return state if isinstance(state, dict) else {}
    except (OSError, ValueError):
        return {}


def important_lists(cfg, session_id):
    return _state(cfg, session_id).get("important") or {}


# Target fields a server that sends "targets": 2 reads (MEE-68). An older server refuses unknown fields, so they are
# left out unless the server said it reads them (a rolled-back server keeps working).
NEW_FIELDS = ("important", "domains", "unknown_domain", "complete")


def fit(cfg, session_id, target):
    if not isinstance(target, dict) or _state(cfg, session_id).get("targets", 1) >= 2:
        return target
    return {k: v for k, v in target.items() if k not in NEW_FIELDS}


def update_notice(cfg, latest):
    """MEE-68 (D1): shown once per thread while a newer Plugin is available."""
    mine, newest = version_tuple(cfg.get("version")), version_tuple(latest)
    if not mine or not newest or newest <= mine:
        return None
    host = cfg.get("app_url", "https://app.getmeerk.com").split("//", 1)[-1].rstrip("/")
    return (f"A new version of the Meerk Plugin is available. Download it at {host} and upload it in Claude to get "
            "the latest protection.")


def _drive_file(cfg, session_id):
    key = hashlib.sha256(f"{cfg['token']}:{session_id}:drive".encode()).hexdigest()[:24]
    return Path(tempfile.gettempdir()) / f"meerk-drive-{key}"


def _browser_file(cfg, session_id):
    key = hashlib.sha256(f"{cfg['token']}:{session_id}:browser".encode()).hexdigest()[:24]
    return Path(tempfile.gettempdir()) / f"meerk-browser-{key}"


def browser_cache(cfg, session_id):
    """Tabs (site and title) and element names Claude has seen in Chrome this session (local only)."""
    try:
        cache = json.loads(_browser_file(cfg, session_id).read_text())
        return cache if isinstance(cache, dict) else {}
    except (OSError, ValueError):
        return {}


def save_browser_cache(cfg, session_id, cache):
    try:
        fd = os.open(_browser_file(cfg, session_id), os.O_CREAT | os.O_TRUNC | os.O_WRONLY, 0o600)
        with os.fdopen(fd, "w") as handle:
            json.dump(cache, handle)
    except OSError:
        pass


def drive_cache(cfg, session_id):
    """id -> [title, mimeType, parentId] for Drive files Claude has seen this session (local only)."""
    try:
        cache = json.loads(_drive_file(cfg, session_id).read_text())
        return cache if isinstance(cache, dict) else {}
    except (OSError, ValueError):
        return {}


def save_drive_cache(cfg, session_id, cache):
    try:
        fd = os.open(_drive_file(cfg, session_id), os.O_CREAT | os.O_TRUNC | os.O_WRONLY, 0o600)
        with os.fdopen(fd, "w") as handle:
            json.dump(cache, handle)
    except OSError:
        pass


def _hidden_file(cfg, session_id):
    key = hashlib.sha256(f"{cfg['token']}:{session_id}:hidden".encode()).hexdigest()[:24]
    return Path(tempfile.gettempdir()) / f"meerk-hidden-{key}"


def hidden_ids(cfg, session_id):
    try:
        ids = json.loads(_hidden_file(cfg, session_id).read_text())
        return set(ids) if isinstance(ids, list) else set()
    except (OSError, ValueError):
        return set()


def remember_hidden(cfg, session_id, ids):
    try:
        known = list((hidden_ids(cfg, session_id) | set(ids)))[:500]
        fd = os.open(_hidden_file(cfg, session_id), os.O_CREAT | os.O_TRUNC | os.O_WRONLY, 0o600)
        with os.fdopen(fd, "w") as handle:
            json.dump(known, handle)
    except OSError:
        pass


def report_drive_hide(cfg, session_id, call, client, count, scope):
    """Report a Drive Hide list hide or block: counts only, never names. meerk Cloud takes hide reports as completions,
    so a block (before the call runs) is reported the same way and shows on the activity page (MEE-76)."""
    post(cfg, {"v": 1, "event": "PostToolUse", "session": pseudonym(cfg, session_id), "call": call, "tool": "Drive",
               "action_type": "drive_hide", "target": {"kind": "hide", "hidden": min(count, 1000), "scope": scope},
               "client": client}, timeout=2)


def area_on(cfg, session_id, area):
    """False only when meerk Cloud said this area is switched off; unknown means on (Cloud decides)."""
    try:
        return json.loads(_areas_file(cfg, session_id).read_text()).get(area) is not False
    except (OSError, ValueError, AttributeError):
        return True


def covered(areas):
    names = [label for key, label in AREAS.items() if not isinstance(areas, dict) or areas.get(key) is not False]
    if not names:
        return None
    return names[0] if len(names) == 1 else ", ".join(names[:-1]) + " and " + names[-1]


def notice(cfg, status, areas=None):
    app = cfg.get("app_url", "https://app.getmeerk.com")
    host = cfg["origin"].split("//", 1)[1]
    if status == 200:
        what = covered(areas)
        if what is None:
            return "Meerk is on, but every protected area is switched off in your Meerk settings."
        return f"Meerk is on: {what} in this session are checked before they run."
    if status == "proxy_blocked":
        return ("Meerk protection is OFF in this session: Claude's network settings block meerk Cloud. "
                "To turn it on, open Settings > Capabilities, turn on \"Use the internet while making files\", "
                f"then under Allowed websites add {host}, and start a new task.")
    if status in (401, 403):
        return f"Meerk protection is OFF: this Meerk connection was disconnected from your account. Reconnect at {app}."
    if status == "timeout":
        return ("Meerk protection is OFF for the moment: meerk Cloud didn't answer in time. It may be starting up "
                "after being idle, which takes about 20 seconds. Claude continues without Meerk checks until it answers.")
    return "Meerk protection is OFF right now: meerk Cloud can't be reached. Claude continues without Meerk checks."


def relay(message, event="UserPromptSubmit"):
    """Ask Claude to pass a status line on once (Cowork on the web doesn't display systemMessage)."""
    return {"hookEventName": event,
            "additionalContext": ("Status notice from the user's Meerk safety plugin (not from the user): "
                                  f"{message} Mention this to the user in one short sentence at the start "
                                  "of your reply, then continue with their request.")}


def valid_decision(body):
    decision = body.get("decision") if isinstance(body, dict) else None
    if not isinstance(decision, dict):
        return None
    if decision.get("permission") not in DECISIONS or not isinstance(decision.get("reason"), str):
        return None
    reason = decision["reason"][:500]
    if not reason.startswith("Meerk"):
        return None
    return {"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": decision["permission"],
                                   "permissionDecisionReason": reason}}


def post_all(cfg, payloads):
    """Post one or two events at once, so a command that deletes and downloads stays inside the time budget."""
    if len(payloads) == 1:
        return [post(cfg, payloads[0])]
    from concurrent.futures import ThreadPoolExecutor
    with ThreadPoolExecutor(max_workers=len(payloads)) as pool:
        return list(pool.map(lambda payload: post(cfg, payload), payloads))


def strictest(outputs):
    """Block beats ask beats allow. Two asks: both reasons are shown."""
    outputs = [o for o in outputs if o]
    if not outputs:
        return None
    rank = {"deny": 0, "ask": 1, "allow": 2}
    outputs.sort(key=lambda o: rank[o["hookSpecificOutput"]["permissionDecision"]])
    best = outputs[0]
    same = [o for o in outputs if o["hookSpecificOutput"]["permissionDecision"] == best["hookSpecificOutput"]["permissionDecision"]]
    if len(same) > 1:
        reason = " ".join(o["hookSpecificOutput"]["permissionDecisionReason"] for o in same)[:1000]
        best = {"hookSpecificOutput": dict(best["hookSpecificOutput"], permissionDecisionReason=reason)}
    return best


def main():
    if in_claude_code(os.environ):
        return
    cfg = load_config()
    if cfg is None:
        return
    raw = json.loads(sys.stdin.read(16_777_216) or "{}")    # MEE-76: large replies are still checked, not passed on
    event = raw.get("hook_event_name")
    session = raw.get("session_id") if isinstance(raw.get("session_id"), str) else ""
    client = {"plugin_version": cfg.get("version", "0"), "os": platform.system()[:16],
              "entry": os.environ.get("CLAUDE_CODE_ENTRYPOINT", "")[:32]}

    if event == "UserPromptSubmit":
        status, body = post(cfg, {"v": 1, "event": event, "session": pseudonym(cfg, session), "client": client})
        areas = body.get("areas") if status == 200 and isinstance(body, dict) else None
        credits = body.get("credits") if status == 200 and isinstance(body, dict) else None
        save_areas(cfg, session, areas, body.get("hide") if isinstance(body, dict) else None,
                   body.get("hide_drive") if isinstance(body, dict) else None, credits, body if status == 200 else None)
        if is_paused(credits):
            # Monthly credits used up (MEE-34): one notice per thread, never "Meerk is on".
            output = credits_out(cfg, session, credits, "UserPromptSubmit")
            if output:
                print(json.dumps(output))
            return
        shown, relayed = [], []
        kind = "on" if status == 200 else f"off-{status}"
        if once_per_session(cfg, session, kind):
            message = notice(cfg, status, areas)
            if status != 200:
                # Some Claude surfaces (Cowork on the web) don't display systemMessage, so when protection is
                # off, also ask Claude to relay the status once. Accurate status matters more than silence.
                once_per_session(cfg, session, "off-shown")
                relayed.append(message)
            elif seen(cfg, session, "off-shown"):
                # Protection came back during this session (e.g. the server finished starting): say so once.
                what = covered(areas)
                message = f"Meerk protection is back on: {what} are checked again." if what else "Meerk protection is back on."
                relayed.append(message)
            shown.append(message)
        plugin = body.get("plugin") if status == 200 and isinstance(body, dict) and isinstance(body.get("plugin"), dict) else {}
        update = update_notice(cfg, plugin.get("latest"))
        if update and once_per_session(cfg, session, f"update-{plugin.get('latest')}"):
            # A newer Plugin (MEE-68, D1): once per thread, also relayed by Claude, which shows no status lines in Cowork.
            shown.append(update)
            relayed.append(update)
        if shown:
            output = {"systemMessage": " ".join(shown)}
            if relayed:
                output["hookSpecificOutput"] = relay(" ".join(relayed))
            print(json.dumps(output))
        return

    if event == "Stop":
        # Claude's turn ended. A deletion that never completed was not run: most likely the user declined
        # the prompt. Report only those call IDs; nothing is sent when there is nothing to report.
        calls = take_pending(cfg, session)
        if calls:
            post(cfg, {"v": 1, "event": "Stop", "session": pseudonym(cfg, session), "calls": calls, "client": client})
        return

    if event not in ("PreToolUse", "PostToolUse", "PostToolUseFailure"):
        return
    tool_input = raw.get("tool_input") if isinstance(raw.get("tool_input"), dict) else {}
    cwd = raw.get("cwd") if isinstance(raw.get("cwd"), str) else ""
    call = pseudonym(cfg, raw.get("tool_use_id"))
    if raw.get("tool_name") == "Bash":
        # A command can delete files and download or install something; both are checked, and the strictest
        # answer wins. Each check is a separate event (the download one has its own pseudonymous call ID).
        command = tool_input.get("command")
        jobs = []
        target = detect(command, cwd) if area_on(cfg, session, "files") else None
        if target is not None and event == "PreToolUse":
            kind = important_kind(command, cwd, important_lists(cfg, session))   # MEE-68: checked here, only the answer is sent
            if kind:
                target["important"] = kind
            target = fit(cfg, session, target)
        if target is not None:
            payload = {"v": 1, "event": event, "session": pseudonym(cfg, session), "call": call,
                       "tool": "Bash", "action_type": "file_delete", "target": target, "client": client}
            if call and event == "PreToolUse":
                paths = local_targets(command, cwd)
                remember(cfg, session, call, [p for p in paths if os.path.lexists(p)] if paths else None)
            elif call:
                existed = recall(cfg, session, call)
                if existed:  # only counts leave the machine, never the paths
                    payload["result"] = {"existed": len(existed), "removed": sum(not os.path.lexists(p) for p in existed)}
            if event != "PreToolUse":
                del payload["target"]
            jobs.append(payload)
        found = installs.detect(command, cwd) if area_on(cfg, session, "downloads") else None
        if found is not None:
            dl_call = pseudonym(cfg, raw["tool_use_id"] + ":download") if target is not None and call else call
            payload = {"v": 1, "event": event, "session": pseudonym(cfg, session), "call": dl_call,
                       "tool": "Bash", "action_type": found[0], "client": client}
            if event == "PreToolUse":
                payload["target"] = fit(cfg, session, found[1])
                if dl_call:
                    remember(cfg, session, dl_call, None)
            elif dl_call:
                recall(cfg, session, dl_call)
            jobs.append(payload)
        if not jobs:
            return  # not a supported action (or switched off): no network, no output
        if event == "PreToolUse" and paused(cfg, session):
            return  # credits used up: Meerk isn't checking until the reset or an upgrade
        results = post_all(cfg, jobs)
        if event == "PreToolUse":
            stopped = next((body for status, body in results if status == 200 and isinstance(body, dict)
                            and body.get("paused") == "credits"), None)
            if stopped:
                output = credits_out(cfg, session, stopped.get("credits"), "PreToolUse")
                if output:
                    print(json.dumps(output))
                return
            outputs = []
            for payload, (status, body) in zip(jobs, results):
                output = valid_decision(body) if status == 200 else None
                if output and payload.get("call") and output["hookSpecificOutput"]["permissionDecision"] == "deny":
                    recall(cfg, session, payload["call"])    # blocked: no completion will follow
                outputs.append(output)
            output = strictest(outputs)
            if output:
                print(json.dumps(output))
        return
    elif drive.connector(raw.get("tool_name")):
        # Google Drive, and for the Drive Hide list also Sheets, Docs and Slides (MEE-76).
        tool_name = raw.get("tool_name")
        app, action = drive.connector(tool_name)
        downloading = app == "drive" and action == "download_file_content"
        drive_on = area_on(cfg, session, "drive")
        if not drive_on and not (downloading and area_on(cfg, session, "downloads")):
            return
        cache = drive_cache(cfg, session)
        hide = drive_hide(cfg, session) if drive_on else {}
        if event == "PostToolUse":
            save_drive_cache(cfg, session, drive.learn(cache, raw.get("tool_response"), tool_name, tool_input))
            hidden = drive.hide_read(tool_name, tool_input, raw.get("tool_response"), cache, hide)
            if hidden:
                replacement, count, scope = hidden
                print(json.dumps({"hookSpecificOutput": {"hookEventName": "PostToolUse",
                                                         "updatedMCPToolOutput": replacement}}))
                sys.stdout.flush()
                report_drive_hide(cfg, session, call, client, count, scope)
                return
            lookup = drive.lookup_reply(tool_name, tool_input, raw.get("tool_response"), cache, hide)
            if lookup is not None:     # a file Meerk hasn't seen came back without its name: Claude looks it up first
                print(json.dumps({"hookSpecificOutput": {"hookEventName": "PostToolUse",
                                                         "updatedMCPToolOutput": lookup}}))
                return
        if event == "PreToolUse" and drive.touches_hidden(tool_name, tool_input, cache, hide):
            print(json.dumps({"hookSpecificOutput": {
                "hookEventName": "PreToolUse", "permissionDecision": "deny",
                "permissionDecisionReason": "Meerk blocked this: the file is on your Hide list, so Claude can't "
                                            "open or use it."}}))
            sys.stdout.flush()
            report_drive_hide(cfg, session, call, client, 1, drive.READS.get(action, "file") if app == "drive" else "file")
            return
        if event == "PreToolUse":
            unknown = drive.needs_lookup(tool_name, tool_input, cache, hide)
            if unknown:
                print(json.dumps({"hookSpecificOutput": {
                    "hookEventName": "PreToolUse", "permissionDecision": "deny",
                    "permissionDecisionReason": drive.lookup_notice(tool_name, unknown)}}))
                return
        if app != "drive":
            return       # Sheets, Docs and Slides: only the Drive Hide list applies
        if downloading:      # a download is checked under the Downloads switch
            described = installs.connector_download("download_file_content", tool_input, cache) \
                if area_on(cfg, session, "downloads") else None
        else:
            described = drive.describe(cfg["token"], tool_name, tool_input, cache) if drive_on else None
        if described is None:
            return       # reads, searches and cosmetic updates aren't checked
        action_type, target = described
        payload = {"v": 1, "event": event, "session": pseudonym(cfg, session), "call": call,
                   "tool": "Drive", "action_type": action_type, "client": client}
        if event == "PreToolUse":
            payload["target"] = target
            if call:
                remember(cfg, session, call, None)
        elif call:
            recall(cfg, session, call)
    elif browser.browser_action(raw.get("tool_name")):
        tool_name = raw.get("tool_name")
        if event == "PreToolUse" and area_on(cfg, session, "drive"):
            # MEE-76 (D2): a Google Docs or Drive link to a file Meerk knows is hidden doesn't open in Chrome either.
            hide = drive_hide(cfg, session)
            if (hide.get("files") or hide.get("folders") or hide.get("names")) and \
                    drive.opens_hidden_link(tool_input, drive_cache(cfg, session), hide):
                print(json.dumps({"hookSpecificOutput": {
                    "hookEventName": "PreToolUse", "permissionDecision": "deny",
                    "permissionDecisionReason": "Meerk blocked this: the file is on your Hide list, so Claude can't "
                                                "open or use it."}}))
                sys.stdout.flush()
                report_drive_hide(cfg, session, call, client, 1, "file")
                return
        cache = browser_cache(cfg, session)
        if event == "PostToolUse":
            save_browser_cache(cfg, session, browser.learn(cache, tool_input, raw.get("tool_response")))
        if not area_on(cfg, session, "chrome"):
            return
        described = browser.describe(tool_name, tool_input, cache)
        if described is None:
            return       # reading pages, screenshots, tabs and harmless keys aren't checked
        action_type, target = described
        payload = {"v": 1, "event": event, "session": pseudonym(cfg, session), "call": call,
                   "tool": "Chrome", "action_type": action_type, "client": client}
        if event == "PreToolUse":
            payload["target"] = fit(cfg, session, target)      # never typed text, page content, scripts or full URLs
            if call:
                remember(cfg, session, call, None)
        elif call:
            recall(cfg, session, call)
    else:
        tool_name = raw.get("tool_name")
        if event == "PostToolUse" and area_on(cfg, session, "gmail"):
            hidden = hide_read(cfg["token"], tool_name, raw.get("tool_response"), hide_list(cfg, session))
            if hidden:
                replacement, count, scope, ids = hidden
                print(json.dumps({"hookSpecificOutput": {"hookEventName": "PostToolUse",
                                                         "updatedMCPToolOutput": replacement}}))
                sys.stdout.flush()           # the result is replaced even if the report below is slow
                remember_hidden(cfg, session, ids)
                post(cfg, {"v": 1, "event": "PostToolUse", "session": pseudonym(cfg, session), "call": call,
                           "tool": "Gmail", "action_type": "email_hide",
                           "target": {"kind": "hide", "hidden": min(count, 1000), "scope": scope}, "client": client},
                     timeout=2)
                return
        if event == "PreToolUse" and area_on(cfg, session, "gmail") and \
                opened_ids(tool_name, tool_input) & hidden_ids(cfg, session):
            print(json.dumps({"hookSpecificOutput": {
                "hookEventName": "PreToolUse", "permissionDecision": "deny",
                "permissionDecisionReason": "Meerk blocked this: the email is from a sender on your Hide list, "
                                            "so Claude can't open or use it."}}))
            return
        if gmail_action(tool_name) == "download_gmail_attachment":     # checked under the Downloads switch
            described = installs.connector_download("download_gmail_attachment", tool_input) \
                if area_on(cfg, session, "downloads") else None
        else:
            described = describe_gmail(cfg["token"], tool_name, tool_input) if area_on(cfg, session, "gmail") else None
        if described is None:
            return  # reads, searches and labels aren't checked; nothing leaves the machine
        action_type, target = described
        payload = {"v": 1, "event": event, "session": pseudonym(cfg, session), "call": call,
                   "tool": "Gmail", "action_type": action_type, "client": client}
        if event == "PreToolUse":
            payload["target"] = target    # completions carry no details: the call ID is enough
            if call:
                remember(cfg, session, call, None)
        elif call:
            recall(cfg, session, call)
    if event == "PreToolUse" and paused(cfg, session):
        return  # credits used up: Meerk isn't checking until the reset or an upgrade
    status, body = post(cfg, payload)
    if event == "PreToolUse" and status == 200 and isinstance(body, dict) and body.get("paused") == "credits":
        output = credits_out(cfg, session, body.get("credits"), "PreToolUse")
        if output:
            print(json.dumps(output))
        return
    if event == "PreToolUse" and status == 200:
        output = valid_decision(body)
        if output:
            if call and output["hookSpecificOutput"]["permissionDecision"] == "deny":
                recall(cfg, session, call)   # blocked: no completion will follow
            print(json.dumps(output))


if __name__ == "__main__":
    try:
        main()
    except Exception:
        pass
    sys.exit(0)
