# Meerk for Claude

Meerk is an independent safety layer for Claude Cowork. Before Claude carries out a supported action, Meerk checks it against your protection settings. It can let the action continue under Claude's normal permissions, block it, or ask you to approve it inside Claude. Your Meerk dashboard shows what happened.

**Where it works:** Claude Cowork. Meerk stays off in Claude Code: it makes no checks there and sends nothing.

This Plugin is the same file for everyone and holds no key. You sign in to Meerk once through the Meerk connector that comes with it, and each Cowork task links itself to your account.

## What Meerk checks

- **File deletions** run through Claude's shell (`rm`, `rmdir`, `find -delete` and similar), including commands Claude runs on your computer when a Cowork task runs in the cloud.
- **Gmail actions** through the Gmail connector: sending, replying, forwarding, saving drafts, moving to the trash, marking as spam, and deleting drafts or labels. Reading and searching mail isn't checked, except that emails from senders on your **Hide list** are removed before Claude sees them.
- **Google Drive actions** through the Drive connector: sharing, trash, moves, renames, sharing settings, new files, copies and access requests. Reading files isn't checked, except that files on your **Drive Hide list** are removed before Claude sees them. The Drive Hide list also covers the Sheets, Docs and Slides connectors.
- **Chrome actions** through Claude in Chrome: clicks, pressing Enter, typing, form fields, page scripts and uploads. Typing a password, card number or API key is spotted on your side and asks you, unless you turn that off in Settings.
- **Installs and downloads:** package installs (pip, npm, brew and others), shell downloads that save a file, scripts downloaded and run at once, making a file executable, and Gmail attachment or Drive file downloads. Meerk checks the source against its list of well-known sites, and an AI service reviews the rest. Websites you trust in Settings are skipped, except downloaded installers and scripts.

You can switch each area off in the Meerk app (Settings › Protection areas).

## What this Plugin runs

- **One Python 3 script** (`hooks/connector.py`, with the modules next to it). Claude starts it:
  - when you send a message;
  - before and after Claude uses its shell (or runs a command on your computer), the Gmail connector, the Google Drive, Sheets, Docs or Slides connectors, or Claude in Chrome;
  - before and after the Meerk connector's own tool;
  - when Claude finishes a turn.
- **Most runs decide on your side in a few milliseconds.** A run that asks meerk Cloud waits 3 seconds at most.
- **Nothing else.** It downloads no code, installs nothing and starts no other program.
- **The Meerk connector,** at `https://api.getmeerk.com/mcp`, with one tool: **Turn on Meerk for this task**.

## What it sends, and where

The Plugin talks only to `api.getmeerk.com`, over HTTPS, and follows no redirects.

- **When you send a message:** a check-in with the Plugin's version, the operating system's name, which Claude app is running, and a scrambled ID for the task. Your message isn't sent.
- **File deletions:** how many files, short file names, the name of the folder they're in, folder categories, whether the deletion is recursive or forced, and whether it involves a folder or file you marked as important.
- **Gmail:** the kind of action, the recipients' domains, a fingerprint of each recipient address (it lets Meerk match your rules and your own addresses, but the address can't be read from it; Meerk doesn't keep it), BCC and reply-all, how many attachments and their file types, and the subject (shortened to 80 characters).
- **Google Drive:** the action, access level, share target (public link, a person's domain plus fingerprint, a group or a Chat space), and the file's short name and type when Claude saw it earlier in the task.
- **Installs and downloads:** the kind, the package manager, up to 5 package names, the domain of each source in the command, a file category and a short file name. Never the command, the full web address, folder paths or file contents.
- **Chrome:** the kind of action, the domain of each site it touches, the button's name or Claude's one-line description of the click, and whether typed text looked like a password, card number or API key. Never what was typed, page content, scripts or full web addresses.
- **Hide lists and important items:** Meerk sends your lists to the Plugin as fingerprints. Matching happens on your side. Only the number of hidden emails or files, or whether something important matched, is reported, never names or paths.
- **When Claude finishes a turn:** which checked actions never ran (for example, because you declined), and how many of the named files were actually removed (counts only), so your dashboard shows the right outcome.
- **AI review:** an AI service that Meerk uses reviews some actions. It receives the same action details as above, with no name, email address or account ID.

File contents, full paths, message bodies, attachments, prompts and conversations are never sent.

## How a task links to your account

1. At your first message in a task, the Plugin makes a random key for that task and keeps it on the machine where the task runs, readable only by that user.
2. It asks Claude to call **Turn on Meerk for this task** with a code made from that key. Claude never sees the key itself.
3. Claude's connector sends your Meerk sign-in with that call, so meerk Cloud links the task's key to your account. Your sign-in never reaches the task or this Plugin.
4. From then on the Plugin checks actions with the task's key.

A task's key works only for checks. It stops after a day without use, after seven days at most, and as soon as you disconnect the sign-in in the Meerk app. A new message links the task again.

The sign-in itself can only link tasks. It can't read or change your Meerk settings, rules or activity.

## What it changes in Claude

- **Before a checked action,** Meerk can ask you to approve it or block it. It never approves an action for you.
- **The one exception** is its own tool: the Plugin approves the **Turn on Meerk for this task** call when it carries this task's code, and refuses any other.
- **Hide lists:** emails and Drive files on your Hide lists are removed from what the Gmail and Drive connectors return to Claude.
- **Status messages:** it asks Claude to tell you when Meerk is on, off or paused, or when a newer version is out, and it replaces the answer of its own tool with one status line.

## Files it keeps

All of them stay on the machine where the task runs, and only that user can read them. In Cowork they disappear with the task.

- **The task's key,** in the Plugin's data folder (or `~/.meerk/tasks`, or the temporary folder).
- **Small working files** named `meerk-…` in the temporary folder: your protected areas and Hide-list fingerprints, the names of Drive files Claude has seen, the actions waiting for an outcome, and which notices were already shown.

## What you need

- Claude Cowork and a Meerk account.
- `python3`. Cowork has it. Where it's missing, the Plugin does nothing.
- `api.getmeerk.com` in Cowork's allowed websites.

## Setup

1. Add the Plugin in Claude: Plugins › Add › Add marketplace › Add from a repository, enter `getmeerk/meerk-plugin`, select Sync, then install **Meerk**.
2. Open Claude's connector settings, find **Meerk** and select **Connect**. Sign in to Meerk and select **Approve**, then confirm in Claude.
3. Allow **Turn on Meerk for this task** always. If Claude shows a card asking to use it, select **Always allow**. If no card appears (in Auto mode, Claude doesn't show one), set it to **Always allow** in the connector's Permissions tab. Without this, Claude may refuse the call, and Meerk stays off in that task. On Team and Enterprise plans, Claude may still ask you once in each task.
4. Allow Meerk's address: Settings › Capabilities › "Use the internet while making files" › Allowed websites › `api.getmeerk.com`.
5. Start a new task. Claude calls the tool once and tells you whether Meerk is on.

Use one Meerk Plugin at a time: if you have two, Claude may run only one of them.

## Known limits

- **Team and Enterprise plans:** your Claude admin may not allow adding outside marketplaces. If you can't add this one, ask your admin to allow it.
- **Turn on Meerk for this task must be set to Always allow** (see Setup). Claude doesn't let Meerk see that setting, so Meerk can't do it for you.
- **Cowork must be allowed to reach `api.getmeerk.com`** (see Setup). Without it, Meerk can't check and tells you so.
- **Cowork only.** Meerk stays off in Claude Code, even though Claude loads your Cowork plugins there too.
- **One Meerk Plugin at a time.** If you still have the personal Meerk Plugin you downloaded earlier, remove it on Claude's Plugins page and disconnect it in the Meerk app. If you keep both, Claude may run only one of them.

## If Meerk can't check

Meerk never blocks Claude because of its own problems. If a task can't be linked (no connector, not signed in, or the call was refused), or meerk Cloud can't be reached, Claude continues with its normal permissions and Meerk tells you that protection is off in that task.

## Updates

When you add Meerk's marketplace in Claude, keep **Sync automatically** on. If Claude hasn't updated the Plugin by itself, Meerk tells you once in each Cowork task that a newer version is out, and the Meerk app shows it too. To update:

1. In Claude, open Plugins and select **Add › Manage marketplaces**.
2. In the menu next to **meerk-plugin**, select **Check for updates**.
3. Start a new task. Cowork loads plugins when a task starts, and the Meerk app shows the new version once that task connects.

You don't need to connect Meerk again. If you added the Plugin as a file, add the newer file the same way.

## Disconnect or remove

- **Stop the checks at once:** in the Meerk app, open Account › Your connections and select Disconnect next to "Claude (signed in)". Every task linked through that sign-in stops being checked, and it never links again.
- **Connect again later:** disconnect the Meerk connector in Claude's connector settings, then select Connect.
- **Sign out in Claude:** disconnect the Meerk connector in Claude's connector settings. Tasks already linked keep being checked until their key stops (a day without use, seven days at most); disconnect in the Meerk app too to stop them at once.
- **Remove the Plugin:** in Claude, open Plugins, select Meerk and remove it. Claude deletes the Plugin's data folder with it.

## License

Apache License 2.0. The full text is in the `LICENSE` file. Copyright 2026 Meerk.

The license covers this Plugin's code. It doesn't cover meerk Cloud, and it gives no right to use the Meerk name or logo.

## Support and privacy

- Support: https://getmeerk.com/contact
- Privacy policy: https://getmeerk.com/privacy
- Terms: https://getmeerk.com/terms
- Security: https://getmeerk.com/security
