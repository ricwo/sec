// Command sec keeps API keys and other secrets encrypted, hands them to the
// commands and coding agents that need them, records who asked for what, and
// syncs them between machines.
package main

import (
	"errors"
	"fmt"
	"os"
	"runtime/debug"
	"strings"

	"github.com/ricwo/sec/internal/client"
	"github.com/ricwo/sec/internal/paths"
)

// version is set at build time with -ldflags "-X main.version=…".
var version = ""

func secVersion() string {
	if version != "" {
		return version
	}
	if bi, ok := debug.ReadBuildInfo(); ok && bi.Main.Version != "" && bi.Main.Version != "(devel)" {
		return bi.Main.Version
	}
	return "dev"
}

const usage = `sec keeps secrets encrypted, hands them to the commands and agents that need
them, logs every request, and syncs between machines.

Use secrets (values never appear in listings or logs)
  sec ls [-l] [--json] [PATTERN]   names, statuses and notes. -l adds full notes to the search
  sec get NAME                     print a value, for $(sec get NAME) and pipes
  sec run SPEC... -- CMD...        run CMD with secrets in its environment.
                                   SPEC is NAME, or TARGET=NAME to export NAME as TARGET
  sec env SPEC...                  print export lines, for eval "$(sec env ...)"
  get, run and env take --reason TEXT, which goes into the audit log

  sec ui [--no-open]               manage secrets in a browser window (never shows values)

Change secrets
  sec add NAME [--note T] [--section S] [--status S] [--replace]
                                   store a value from stdin, or a hidden prompt on a terminal
  sec edit NAME [--note T] [--section S] [--status S]
                                   change a secret's notes or status, keeping its value
  sec rm NAME                      delete a secret (its history is kept)
  sec history NAME                 every version: when, where and by whom (never values)
  sec import FILE [--replace] [-n]
                                   import a .env file

Sync
  sec sync [HOST|DIR...] [-n] [--take local|remote] [--init]
                                   exchange changes with other machines over ssh, or with a
                                   directory. With no target, syncs with every machine synced
                                   before. push is another name for sync
  sec conflicts                    secrets changed on two machines at once
  sec resolve [NAME] [--keep ID|newest] [--split]
                                   settle conflicts; asks on a terminal

Lock and unlock
  sec init [--from HOST [--replace]] [--import FILE] [--trust]
                                   create a store, or copy one from another machine. --replace
                                   swaps out this machine's store (after a rekey elsewhere);
                                   --trust accepts the store now in the store directory
  sec unlock [--ttl 8h] [--stdin] [--remote HOST]
                                   unlock with a passphrase or this machine's identity file.
                                   --remote unlocks HOST from here
  sec lock                         forget the key until the next unlock
  sec status                       what sec knows about this machine
  sec recipients [add ...|rm LABEL]
                                   the ways the store can be unlocked (see sec recipients --help)
  sec rekey                        move the store to a new key, after a passphrase or key may
                                   have leaked. Other machines then run sec init --from HOST --replace

Audit
  sec log [PATTERN] [--agent A] [--session S] [--since 7d] [-n 50] [-l] [--json]
                                   who asked for which secret, and when
  sec log --unused [--since 90d]   secrets nobody asked for
  sec log --match                  who received a value (read from stdin), say a leaked key
  sec log --verify                 check the log's hash chain

Daemon
  sec daemon [--stop]              run the daemon in the foreground, or stop it
  sec service install|uninstall|status
                                   run the daemon as a systemd user service or launchd agent
  sec path [--state|--config]     print the store directory (or this machine's state or config)
  sec version

Exit codes: 1 error or not found, 2 the secret's status forbids handing it out
(INACTIVE), 3 sec is locked, 4 a sync finished with conflicts left to settle.

Environment: SEC_STORE, SEC_STATE, SEC_CONFIG and SEC_SOCK override where sec keeps
the store, this machine's state (audit log, socket), its identity file and the
daemon socket.`

var commands = map[string]func(paths.Dirs, []string) error{
	"ls":         cmdLs,
	"list":       cmdLs,
	"get":        cmdGet,
	"run":        cmdRun,
	"env":        cmdEnv,
	"add":        cmdAdd,
	"edit":       cmdEdit,
	"rm":         cmdRm,
	"history":    cmdHistory,
	"import":     cmdImport,
	"sync":       cmdSync,
	"push":       cmdSync,
	"conflicts":  cmdConflicts,
	"resolve":    cmdResolve,
	"init":       cmdInit,
	"unlock":     cmdUnlock,
	"lock":       cmdLock,
	"status":     cmdStatus,
	"recipients": cmdRecipients,
	"rekey":      cmdRekey,
	"log":        cmdLog,
	"ui":         cmdUI,
	"daemon":     cmdDaemon,
	"service":    cmdService,
	"path": func(d paths.Dirs, args []string) error {
		p, err := parseArgs(args, flag{long: "state"}, flag{long: "config"})
		if err != nil {
			return err
		}
		switch {
		case p.has("state"):
			fmt.Println(d.State)
		case p.has("config"):
			fmt.Println(d.Config)
		default:
			fmt.Println(d.Store)
		}
		return nil
	},
	"version": func(paths.Dirs, []string) error {
		fmt.Println("sec " + secVersion())
		return nil
	},
}

func main() {
	args := os.Args[1:]
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" || args[0] == "help" {
		fmt.Println(usage)
		return
	}
	if args[0] == "--version" {
		args[0] = "version"
	}
	cmd, ok := commands[args[0]]
	if !ok {
		die(fmt.Errorf("unknown command %q. See sec --help", args[0]))
	}
	dirs, err := paths.Resolve()
	if err != nil {
		die(err)
	}
	if err := cmd(dirs, args[1:]); err != nil {
		die(err)
	}
}

// exitError carries an exit code without a message of its own.
type exitError struct {
	msg  string
	code int
}

func (e *exitError) Error() string { return e.msg }

// failure returns an error's message, without "sec: ", and its exit code.
func failure(err error) (msg string, code int) {
	code = 1
	var ce *client.Error
	var ee *exitError
	switch {
	case errors.As(err, &ce):
		code = ce.Code
	case errors.As(err, &ee):
		code = ee.code
	}
	return strings.TrimPrefix(err.Error(), "sec: "), code
}

func die(err error) {
	msg, code := failure(err)
	if msg != "" {
		fmt.Fprintln(os.Stderr, "sec: "+msg)
	}
	os.Exit(code)
}
