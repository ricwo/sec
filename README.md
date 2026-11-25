# sec

Secrets for you and your coding agents. `sec` keeps API keys encrypted on disk, hands them to the commands that need them without putting them in a transcript, records which agent asked for which key and when, and syncs between machines with conflicts you can settle one key at a time.

```sh
sec run OPENAI_API_KEY -- python job.py
curl -H "Authorization: Bearer $(sec get VERCEL_TOKEN)" https://api.vercel.com/v2/user
sec log
```

```
11-17 10:02:11  claude-code 4de8497a   run       OPENAI_API_KEY             ok      ~/dev/app (main)
11-17 10:02:40  codex 019a44c2         get       VERCEL_TOKEN               ok      ~/dev/web (fix-deploy)
11-17 10:05:03  -                      get       STRIPE_SECRET_KEY          locked  ~/dev/shop
```

## Install

Linux and macOS. Each release has static binaries for both (amd64, arm64), with checksums:

```sh
gh release download -R ricwo/sec -p sec-darwin-arm64 -O ~/.local/bin/sec && chmod +x ~/.local/bin/sec
```

From source (Go 1.26 or later): `make install` (into `~/.local/bin`), or `go install github.com/ricwo/sec/cmd/sec@latest`. Releases are cut by pushing a tag: `git tag v0.2.0 && git push --tags`.

## Start

```sh
sec init                      # choose a passphrase (--import FILE also imports a .env file)
sec ls                        # names, statuses, notes; never values
pbpaste | sec add NEWVENDOR_API_KEY --note "read-only, expires 2027-01"
sec service install           # keep the daemon running (systemd user unit or launchd agent)
```

On another machine with `sec` installed:

```sh
sec init --from laptop        # copy the store over ssh, then unlock with the same passphrase
sec sync                      # later: exchange changes with every machine synced before
```

## Using secrets

| Command | |
|---|---|
| `sec get NAME` | print a value, for `$(sec get NAME)` and pipes |
| `sec run SPEC... -- CMD...` | run a command with secrets in its environment. `SPEC` is `NAME`, or `TARGET=NAME` to export under another name |
| `sec env SPEC...` | `export` lines, for `eval "$(sec env ...)"` in an `.envrc` |
| `sec ls [-l] [--json] [PATTERN]` | search names and sections (`-l`: notes too) |

`get`, `run` and `env` take `--reason TEXT` (or `SEC_REASON`), which goes into the audit log. Exit codes: 1 for an error or an unknown name, 2 when the secret's status forbids handing it out (a status starting with `INACTIVE`, `REVOKED` or `EXPIRED`, so `INACTIVE (401)` counts), 3 when sec is locked, 4 when a sync left conflicts to settle.

Secrets carry a status and a note, so a store can say what each key is for, where else it lives, and whether it still works:

```sh
sec edit OPENAI_API_KEY --status ACTIVE --note "prod org | also in: api/.env"
sec history OPENAI_API_KEY    # every version: when, on which machine, by which agent
sec rm OLD_TOKEN              # a deletion is a version too; history stays
```

## In a browser

`sec ui` opens a page to manage secrets: search and filter them, edit notes and statuses, retire keys nobody uses, see each one's history, settle conflicts, sync, and read the audit log.

The page never shows a value. **Copy** has sec put the value on the clipboard, and take it off again after 30 seconds (`--clear-after`). To add a secret or replace a value, copy it first; sec stores what is on the clipboard, and the page only tells you how many characters that is. On macOS copied values stay on this machine and are marked so that clipboard managers which honour the marker skip them. On Linux this needs `wl-clipboard`, `xclip` or `xsel`.

`sec ui` runs until Ctrl-C, or half an hour without use. Unlocking stays in the terminal, so the passphrase never reaches a browser.

## For agents

Give your agents these rules (as a skill, an `AGENTS.md` entry, or a system prompt):

```
Secrets come from `sec`. Never read store files or print values.
- Find a key: sec ls PATTERN (names, statuses, notes; never values)
- Use a key: sec run NAME -- cmd, or $(sec get NAME) inside the command that needs it.
  TARGET=NAME exports a key under the name a tool expects.
- Add --reason "why" when the purpose is not obvious from the command.
- Exit code 3 means sec is locked: ask the user to run `sec unlock`. Do not try to unlock it.
- Exit code 2 means the key is marked INACTIVE: ask which key to use instead.
```

Each request is attributed to the agent and session that made it, from the environment variables agents set (`CLAUDECODE`, `CLAUDE_CODE_SESSION_ID`, `CODEX_THREAD_ID`, `PI_SESSION_ID`, `AI_AGENT`, …) checked against the caller's parent processes. `sec log -l` shows the command the agent was running when it asked.

## Sync and conflicts

```sh
sec sync my-server            # over ssh; my-server needs sec too
sec sync /Volumes/backup/sec  # or with a directory
sec sync -n                   # what would change
```

```
  ↓ from my-server  updated: HF_TOKEN · added: EXA_API_KEY
  ↑ to my-server    updated: LINEAR_API_KEY
  ! changed on both machines: SLACK_TOKEN
  Settle 1 conflict now? [Y/n]

SLACK_TOKEN changed on 2 machines:
  1  2026-11-17 10:02  laptop (here)   claude-code 4de8497a  9d39f0c2  ACTIVE  value 9f2c1a3b (52 chars)
  2  2026-11-17 09:58  my-server       -                     40a1b7e3  ACTIVE  value 3a1b2c3d (52 chars)
  Keep [1], [2], [b]oth (1 stays SLACK_TOKEN, the others become SLACK_TOKEN__2…), or [s]kip?
✓ in sync with my-server · 96 secrets
```

Every change is a new, immutable version file, and a sync copies the files each side is missing. Nothing is overwritten (except a damaged copy, which sync replaces with the intact one), so a sync never loses a change, and deletions travel like any other change. A secret changed on two machines between syncs ends up with two current versions; reads use the newest and warn until you pick one with `sec resolve` (interactively, or `--keep ID`, `--split` to keep both), or `sec sync --take local|remote`. `sec sync` exits 4 while conflicts remain. The same change made on two machines is not a conflict. Values are compared by keyed fingerprints, so you can tell versions apart without seeing them. Names that differ only in case (`api_key`, `API_KEY`) are refused, since macOS cannot keep them apart.

Because files never change, a store can also live in a Syncthing or Dropbox folder: there is nothing for them to conflict on.

## Locking and unlocking

The store is encrypted to a single store key. That key is itself encrypted once per *unlock method*, and the daemon holds it in memory after `sec unlock`, so commands and agents never need the passphrase.

```sh
sec unlock                    # passphrase, or this machine's identity file
sec unlock --ttl 8h           # lock again after 8 hours
sec unlock --remote my-server # unlock a headless machine from this one
sec lock
sec recipients                # the unlock methods
sec recipients add passphrase backup
sec recipients add keyfile    # the daemon unlocks itself at start (see below)
sec recipients add mac-se age1se1...   # a hardware key: age-plugin-se, age-plugin-yubikey
sec recipients rm backup      # on every machine, after sync
sec rekey                     # a new store key, after a leak
```

Removing an unlock method deletes its file here and leaves a marker, authenticated with the store key and bound to that exact file, so the other machines remove it when they next unlock. A marker that turns up from anywhere else (say a backup folder others can write to) is ignored, and a marker never removes the method a machine actually unlocks with.

Removing a method retires a way in; it does not lock anyone out. Whoever held that passphrase and a copy of the store, or the store key itself, can still read every secret, including ones added later. If a passphrase or key may have leaked, run `sec rekey`: it moves the store to a new key with a new passphrase, keeping every secret and its history. Other machines then switch with `sec init --from HOST --replace` (or `sec init --trust` where Syncthing brings the new store), and old copies of the store should be deleted.

A `keyfile` unlock method stores a key in `~/.config/sec/identity`, so the daemon unlocks without anyone typing a passphrase, which is convenient on a server that reboots. Anyone who can read that file can unlock the store; use it where that trade is acceptable.

## The audit log

The daemon writes every request to `~/.local/state/sec/audit.db` (SQLite) before it answers, and refuses to hand out a value it could not log. A row records:

- what: operation, secret, version, outcome, and a keyed fingerprint of the value served (never the value);
- who, from the kernel: the caller's pid and uid;
- who, as observed: executable, arguments, working directory, git repository and branch, parent processes, and the command its parent was running, with secret values and token-shaped strings redacted;
- who, as claimed: the agent, its version and session, its terminal pane, and whether the agent's process really is among the caller's parents.

```sh
sec log                       # the last 50 requests
sec log SLACK --since 7d -l   # with details
sec log --session 4de8497a    # one agent session
sec log --unused --since 90d  # keys nobody asked for: candidates to revoke
pbpaste | sec log --match     # which requests received this (leaked?) value; matched inside
                              # the daemon, at most one a second, whole values only
sec log --verify              # check the hash chain
```

Rows are hash-chained and SQLite triggers refuse edits. That catches accidents; it does not stop a process running as you, which can drop the triggers and rewrite the chain. Each machine keeps its own log, and logs are never synced.

## What sec protects against, and what it does not

sec runs as you, beside agents that run as you. Within that, it does what it can:

- **Encrypted at rest.** Values, statuses and notes are encrypted with [age](https://age-encryption.org) to a hybrid post-quantum key. Copies in backups, NAS folders and synced directories, and stealers that scan home directories for `.env` files, get ciphertext.
- **Values stay out of transcripts.** `sec run` and `$(sec get …)` put a value straight into the command that needs it; listings, history, logs and sync reports never show one.
- **The daemon resists inspection.** On Linux it is non-dumpable (as ssh-agent is), so other processes of the same user cannot read its memory or environment through `/proc`; on macOS it denies debuggers. Core dumps are off.
- **Synced copies cannot be turned against you.** Each version carries a MAC keyed by the store key, and only versions that verify count: a file planted by someone who can write to a synced folder or backup, but has no key, has no effect beyond a line in `sec status`. Each machine records which store it trusts the first time it uses it (`store.json` in its state directory), so a rewritten `sec.json` cannot swap in another key, and which versions it has seen, so a deleted or damaged newest version makes reads fail instead of quietly serving the previous value. While sec is locked, listings and sync reports rely on headers that cannot be checked yet.
- **Accountability.** Every request is logged with its caller before a value leaves the daemon; values are not handed to a caller the daemon cannot inspect.

- **The browser page sees no values.** `sec ui` listens on 127.0.0.1 only. It answers only its own page (so no website or other local server can send it requests, or rebind a name to it), only with a session key that the link it opens is exchanged for once, and the key is never in a cookie. Every copy and change goes through the daemon and the log, and is printed in the terminal.

It does not stop a process running as you from asking the daemon for a secret, exactly as an agent does. Attribution says which agent asked; it cannot prove it, since a process can set any environment variable and code an agent runs (including a package's install script) has the agent among its parents ("verified" means the agent's own executable is among them). A secret handed to a command with `sec run` sits in that command's environment, readable by other processes of the same user while it runs.

Nor can it keep the store key from a determined process running as you at the moment you unlock: such a process can read your terminal, or stop the daemon and stand in for it. sec makes this harder (the commands that handle the passphrase or key are themselves non-dumpable, and they refuse to talk to anything at the socket that is not hardened like the daemon), but on a machine where you do not trust everything that runs as you, run sec under a separate account. Browser extensions that may read every page can read the names and notes in `sec ui`, and could press its buttons: copy a value, then read the clipboard if they are allowed to. Such an extension, or a process running as you that got hold of the session key, would show up in the log as `sec ui`. Treat the log as evidence, and keep the secrets an agent can reach to the ones it needs.

## Files

| Path | |
|---|---|
| `~/.local/share/sec` | the store: `sec.json`, `keys/NAME/ID.sec`, `unlock/LABEL.age`. Safe to sync and back up |
| `~/.local/state/sec` | this machine's audit log, daemon socket and log, which store it trusts (`store.json`), the versions it has seen, and remembered sync targets. Never sync it |
| `~/.config/sec/identity` | this machine's age identities, for unlock methods that need no passphrase |

`SEC_STORE`, `SEC_STATE`, `SEC_CONFIG` and `SEC_SOCK` override them (as do the `XDG_*` variables). To keep the store in a synced folder, point `SEC_STORE` there or symlink `~/.local/share/sec` to it.

A version file is three plaintext lines (format, a JSON header with name, id, parents, time, host, author and operation, and the MAC) followed by an armored age payload. So the store can be inspected and synced while locked, and read with the `age` command (1.3 or later) if sec is ever gone:

```sh
age -d unlock/passphrase.age > store.key                        # asks for the passphrase
tail -n +4 keys/OPENAI_API_KEY/<id>.sec | age -d -i store.key   # {"value":"…","status":…}
```

## Moving from a `.env` file

`sec import FILE` reads any `.env` file the way python-dotenv 1.2 does (without `${…}` expansion). A status line such as `# ACTIVE (200) | note` directly above a group of variables becomes their status and note; other comments are never kept, since they often hold old values. `# ===== name =====` headers become sections, and commented-out variables (`# NAME=…`, `#NAME=…`) are stored as INACTIVE and never handed out. Importing twice changes nothing, and secrets changed or deleted here since are left alone; `--replace` takes the file's version.

## Status

Works on Linux and macOS (amd64, arm64). Hardware unlock methods (`age-plugin-se`, `age-plugin-yubikey`) go through age's plugin protocol and are not yet covered by tests; like any method that is not a passphrase or a sec keyfile, they are not post-quantum, and the store key is only as strong as its weakest unlock method. Not yet supported: shipping audit log checkpoints off the machine.
