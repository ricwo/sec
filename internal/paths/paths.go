// Package paths decides where sec keeps its files.
package paths

import (
	"fmt"
	"os"
	"path/filepath"
)

// Dirs are sec's locations. Each can be overridden with an environment variable.
type Dirs struct {
	// Store holds the encrypted secrets. It is safe to sync (Syncthing, a NAS,
	// sec sync). SEC_STORE, default $XDG_DATA_HOME/sec or ~/.local/share/sec.
	Store string
	// State holds this machine's audit log, daemon socket and log, and sync state.
	// Never sync it. SEC_STATE, default $XDG_STATE_HOME/sec or ~/.local/state/sec.
	State string
	// Config holds this machine's identity file, if any. SEC_CONFIG, default
	// $XDG_CONFIG_HOME/sec or ~/.config/sec.
	Config string
	// Sock is the daemon socket. SEC_SOCK, default State/daemon.sock.
	Sock string
}

// Resolve returns the directories for this process.
func Resolve() (Dirs, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return Dirs{}, fmt.Errorf("finding home directory: %w", err)
	}
	pick := func(env, xdg, def string) string {
		if v := os.Getenv(env); v != "" {
			return expand(v, home)
		}
		if v := os.Getenv(xdg); v != "" && filepath.IsAbs(v) {
			return filepath.Join(v, "sec")
		}
		return filepath.Join(home, def, "sec")
	}
	d := Dirs{
		Store:  pick("SEC_STORE", "XDG_DATA_HOME", ".local/share"),
		State:  pick("SEC_STATE", "XDG_STATE_HOME", ".local/state"),
		Config: pick("SEC_CONFIG", "XDG_CONFIG_HOME", ".config"),
	}
	d.Sock = filepath.Join(d.State, "daemon.sock")
	if v := os.Getenv("SEC_SOCK"); v != "" {
		d.Sock = expand(v, home)
	}
	return d, nil
}

// IdentityFile is this machine's age identity file, used by unlock methods that
// need no passphrase.
func (d Dirs) IdentityFile() string { return filepath.Join(d.Config, "identity") }

// AuditDB is this machine's audit log.
func (d Dirs) AuditDB() string { return filepath.Join(d.State, "audit.db") }

// TrustFile records which store this machine trusts (see store.OpenPinned).
func (d Dirs) TrustFile() string { return filepath.Join(d.State, "store.json") }

// SeenFile records the versions of store id this machine has verified.
func (d Dirs) SeenFile(id string) string { return filepath.Join(d.State, "seen-"+id) }

// MachineID is a random id for this machine, to recognise syncing with itself.
func (d Dirs) MachineIDFile() string { return filepath.Join(d.State, "machine-id") }

// DaemonLock is held by the daemon serving this state directory for as long as
// it runs.
func (d Dirs) DaemonLock() string { return filepath.Join(d.State, "daemon.lock") }

// SockLock is held by the daemon serving Sock for as long as it runs.
func (d Dirs) SockLock() string { return d.Sock + ".lock" }

// DaemonLog is where an auto-started daemon writes its messages.
func (d Dirs) DaemonLog() string { return filepath.Join(d.State, "daemon.log") }

func expand(p, home string) string {
	if p == "~" {
		return home
	}
	if len(p) > 1 && p[:2] == "~/" {
		return filepath.Join(home, p[2:])
	}
	abs, err := filepath.Abs(p)
	if err != nil {
		return p
	}
	return abs
}
