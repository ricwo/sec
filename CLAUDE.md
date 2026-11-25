# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

`sec` is a Go secrets manager for a developer and their coding agents: encrypted store, a daemon that serves values and audits every request, and file-level sync between machines. `README.md` is the user documentation and the threat model; read it before changing behaviour.

## Commands

```sh
make build        # bin/sec (CGO_ENABLED=0, -trimpath; version from git describe)
make test         # go test -race ./...
make lint         # gofmt, go vet, staticcheck and govulncheck (fetched with go run …@latest)
make dist         # cross-compile linux/darwin × amd64/arm64 into dist/
make ui           # rebuild the page `sec ui` serves (Node 24); its output is committed
make install      # copy bin/sec to ~/.local/bin, replacing (never writing through) a symlink there

go test -race -run TestEndToEnd ./cmd/sec          # one e2e test; TestMain builds the binary first
go test -race -run TestName ./internal/store       # one package test
```

Run `make test lint` before opening a PR. CI runs the tests on Linux and macOS with `-race`, then gofmt, staticcheck, govulncheck and `make dist`. Pushing a `v*` tag runs `.github/workflows/release.yml`, which publishes the four binaries and `SHA256SUMS`.

## Running the binary by hand

Without overrides, `sec` uses the real store (`~/.local/share/sec`), state (`~/.local/state/sec`), config (`~/.config/sec`) and daemon. Always point `SEC_STORE`, `SEC_STATE`, `SEC_CONFIG` and `SEC_SOCK` at a temporary directory, and keep it short: Unix socket paths have a length limit. `newMachine` in `cmd/sec/e2e_test.go` shows the setup. With `SEC_STORE` or `SEC_SOCK` set, the client starts its own daemon and never the installed systemd or launchd service. Do not run `sec service install` while developing. To test sync, use directory sync (`sec sync /some/dir`) or a fake `ssh` placed first in `PATH`, never a real host.

## Architecture

One binary plays four roles: the CLI (`cmd/sec`), the daemon (`sec daemon`), the sync peer (`sec sync --serve`, run over ssh), and the server of a local web page (`sec ui`).

**Request path.** Most commands call `client.Do`, which sends one JSON `proto.Request` per connection over the Unix socket. If no daemon answers, the client starts one (`sec daemon` in a new session, with an environment stripped to `daemonEnv`). It then refuses to talk to a peer that is not hardened (`procinfo.Hardened`). In `internal/daemon`, `handlers.go` handles the request against the store key held in memory, `context.go` gathers caller evidence (kernel pid and uid from `procinfo.Peer`, parent processes, cwd, git branch, plus the agent identified by `internal/agent`), and every request is written to `internal/audit` before a value leaves the daemon.

**Commands that bypass the daemon.** `init`, `unlock`, `recipients` and `rekey` handle the passphrase or store key themselves, so they call `hardenSelf()` first. `sync` reads and writes store files directly through `internal/syncer`, then asks the daemon about conflicts. `status` and `log --unused` read store headers, which are plaintext.

**Store (`internal/store`).** Layout: `sec.json`, `unlock/LABEL.age` (the store identity wrapped for one unlock method), `unlock/LABEL.revoked`, and `keys/NAME/<uuidv7>.sec`. A version file holds three plaintext lines (format, a JSON header with parents, host, author and op, and a MAC keyed by the store key), followed by an armored age payload (value, status, note). `entry.go` builds each secret's version DAG: heads, conflicts, deletions, and twins (the same change made on two machines, which is not a conflict). `OpenPinned`/`WritePin` record which store this machine trusts (`state/store.json`). The daemon's `seen.go` records which versions this machine has verified (`state/seen-<storeid>`).

**Sync (`internal/syncer`).** A sync is the union of immutable files, exchanged as JSON lines over any byte stream (the protocol is in the package doc). `Classify` and `report.go` turn a round into the summary the user sees ("updated", "added", "changed on both machines").

**Web page.** `cmd/sec/webui.go` is the server and its access checks, `webui_api.go` the API: most calls become a `proto.Request`, the log is read through `internal/audit`, and sync runs `sec sync` as a child. `webui_clipboard.go` holds the child processes `sec ui --copy`, `--paste` and `--peek`, which move values between the daemon and `internal/clipboard`. The page's source is in `ui/` (React and the Astryx design system, Y2K theme; read `ui/AGENTS.md` before changing it) and is built into `internal/webui/dist`, which is committed and embedded. After changing `ui/`, run `make ui` and commit the result; CI fails if it differs. Built files must work under the strict Content-Security-Policy: nothing inline, nothing from another host.

**Other packages.** `legacy` parses `.env` files the way python-dotenv 1.2 does: status comments become status and note, `# ===== x =====` headers become sections, commented-out variables are imported as INACTIVE. `procinfo` has per-OS files (`/proc` on Linux, sysctl on macOS). `paths` resolves the `SEC_*` and `XDG_*` overrides.

## Invariants

Reviews found real attacks against each of these. Do not weaken one without a stated reason the maintainer agrees to.

- **Version files are immutable.** A change writes a new file. Sync copies only missing files and overwrites nothing except a damaged copy.
- **Only verified versions count.** While unlocked, a version is used only if its MAC verifies. A missing or damaged newest version makes reads fail; they never fall back to an older value.
- **Removal markers** carry an HMAC bound to the exact unlock file, and never remove the method a machine unlocks with. Removing a method does not revoke access; `sec rekey` does.
- **Audit before answer.** The daemon writes the log row before handing out a value and refuses if it can't. Every logged column is redacted, including encoded forms of values. Callers the daemon cannot inspect get nothing.
- **The web page never gets a value**, in either direction, and neither does the long-running `sec ui` process. The server checks Host, Origin, content type and session key on every API call; the link's token works once; there are no cookies. Passphrases are never asked for in the page. An edit names the version it is based on, and the daemon refuses it if the secret has changed since. The page's status check is not logged and never starts the daemon.
- **Hardening.** The daemon and the passphrase/key commands are non-dumpable (`PR_SET_DUMPABLE=0` on Linux, `PT_DENY_ATTACH` on macOS, no core dumps).
- **Exit codes are an interface** (`proto.Code*`): 1 error or unknown name, 2 status forbids serving (`INACTIVE`, `REVOKED`, `EXPIRED`, matched by first word), 3 locked, 4 sync left conflicts. Scripts depend on them.
- **Compatibility:** `get`, `run` with `TARGET=NAME`, `env`, `ls -l`, `add --note --section --replace` and the `push` alias for `sync` keep their current behaviour.

## Tests

- Any change to store, sync, daemon or import gets an e2e case in `cmd/sec/e2e_test.go`. These drive the real binary through `machine` helpers (`ok`, `code`, `run`), using directory sync between two machines.
- A security fix comes with a regression test that reproduces the attack.
- Fixtures use made-up values only. Never print a secret value, or a hash or fingerprint of one, in output, logs or tests.
