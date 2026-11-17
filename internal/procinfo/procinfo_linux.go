//go:build linux

package procinfo

import (
	"bytes"
	"errors"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

// Peer returns the pid and uid of the process connected to c, from SO_PEERCRED.
func Peer(c *net.UnixConn) (pid, uid int, err error) {
	raw, err := c.SyscallConn()
	if err != nil {
		return 0, 0, err
	}
	var cred *unix.Ucred
	var cerr error
	if err := raw.Control(func(fd uintptr) {
		cred, cerr = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
	}); err != nil {
		return 0, 0, err
	}
	if cerr != nil {
		return 0, 0, cerr
	}
	return int(cred.Pid), int(cred.Uid), nil
}

// Inspect reads /proc/<pid>. Only the environment variables named in envKeys
// are kept.
func Inspect(pid int, envKeys []string) Proc {
	p := Proc{PID: pid, UID: -1}
	base := fmt.Sprintf("/proc/%d", pid)
	if fi, err := os.Stat(base); err == nil {
		if st, ok := fi.Sys().(*syscall.Stat_t); ok {
			p.UID = int(st.Uid)
		}
	}
	if b, err := os.ReadFile(base + "/stat"); err == nil {
		s := string(b)
		open, close := strings.IndexByte(s, '('), strings.LastIndexByte(s, ')')
		if open >= 0 && close > open && close+2 <= len(s) {
			p.Comm = s[open+1 : close]
			f := strings.Fields(s[close+2:])
			if len(f) > 19 {
				p.PPID, _ = strconv.Atoi(f[1])
				tty, _ := strconv.Atoi(f[4])
				p.TTY = tty != 0
				p.Start, _ = strconv.ParseUint(f[19], 10, 64)
			}
		}
	}
	p.Exe, _ = os.Readlink(base + "/exe")
	p.Cwd, _ = os.Readlink(base + "/cwd")
	if b, err := os.ReadFile(base + "/cmdline"); err == nil {
		p.Argv = splitNUL(b)
	}
	if len(envKeys) > 0 {
		if b, err := os.ReadFile(base + "/environ"); err == nil {
			p.Env = pickEnv(splitNUL(b), envKeys)
		}
	}
	return p
}

// CwdIsClaimed is false where Inspect reads the working directory itself.
const CwdIsClaimed = false

// StartTime returns when pid started (clock ticks since boot), or 0.
func StartTime(pid int) uint64 {
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return 0
	}
	s := string(b)
	i := strings.LastIndexByte(s, ')')
	if i < 0 || i+2 > len(s) {
		return 0
	}
	f := strings.Fields(s[i+2:])
	if len(f) <= 19 {
		return 0
	}
	t, _ := strconv.ParseUint(f[19], 10, 64)
	return t
}

// Hardened reports whether pid hides its memory and environment from other
// processes of the same user, as a sec daemon does.
func Hardened(pid int) bool {
	_, err := os.ReadFile(fmt.Sprintf("/proc/%d/environ", pid))
	return errors.Is(err, os.ErrPermission)
}

// Harden stops other processes of the same user from attaching to this one or
// reading its memory and environment through /proc, and disables core dumps.
// It is what ssh-agent does.
func Harden() error {
	if err := unix.Prctl(unix.PR_SET_DUMPABLE, 0, 0, 0, 0); err != nil {
		return fmt.Errorf("prctl(PR_SET_DUMPABLE): %w", err)
	}
	return unix.Setrlimit(unix.RLIMIT_CORE, &unix.Rlimit{})
}

func splitNUL(b []byte) []string {
	b = bytes.TrimRight(b, "\x00")
	if len(b) == 0 {
		return nil
	}
	parts := bytes.Split(b, []byte{0})
	out := make([]string, len(parts))
	for i, p := range parts {
		out[i] = string(p)
	}
	return out
}

func pickEnv(env []string, keys []string) map[string]string {
	want := make(map[string]bool, len(keys))
	for _, k := range keys {
		want[k] = true
	}
	out := map[string]string{}
	for _, kv := range env {
		if k, v, ok := strings.Cut(kv, "="); ok && want[k] {
			out[k] = v
		}
	}
	return out
}
