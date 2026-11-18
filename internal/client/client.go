// Package client talks to the sec daemon, starting it when it is not running.
package client

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"github.com/ricwo/sec/internal/paths"
	"github.com/ricwo/sec/internal/procinfo"
	"github.com/ricwo/sec/internal/proto"
	"github.com/ricwo/sec/internal/store"
)

// Error is a failed request, carrying the exit code the command should use.
type Error struct {
	Msg  string
	Code int
}

func (e *Error) Error() string { return e.Msg }

// Do sends req to the daemon, starting the daemon if needed, and returns its
// response. A response that reports a failure is returned as an *Error.
func Do(dirs paths.Dirs, req *proto.Request) (*proto.Response, error) {
	if !store.Exists(dirs.Store) {
		return nil, &Error{Msg: fmt.Sprintf("no store at %s. Create one with `sec init`, or copy one from another machine with `sec init --from HOST`", dirs.Store), Code: proto.CodeError}
	}
	req.Store = dirs.Store
	if req.Cwd == "" {
		req.Cwd, _ = os.Getwd()
	}
	c, err := dial(dirs.Sock)
	if err != nil {
		if err := Start(dirs); err != nil {
			return nil, err
		}
		c, err = waitDial(dirs.Sock, 5*time.Second)
		if err != nil {
			return nil, fmt.Errorf("the sec daemon did not start; see %s: %w", dirs.DaemonLog(), err)
		}
	}
	defer c.Close()
	if err := checkDaemon(c, dirs); err != nil {
		return nil, err
	}
	c.SetDeadline(time.Now().Add(3 * time.Minute))
	if err := json.NewEncoder(c).Encode(req); err != nil {
		return nil, err
	}
	var resp proto.Response
	if err := json.NewDecoder(c).Decode(&resp); err != nil {
		return nil, fmt.Errorf("reading the daemon's reply: %w", err)
	}
	if !resp.OK {
		code := resp.Code
		if code == 0 {
			code = proto.CodeError
		}
		return &resp, &Error{Msg: resp.Error, Code: code}
	}
	return &resp, nil
}

// checkDaemon refuses to talk to whatever answers on the socket unless it runs
// as this user and is hardened the way a sec daemon is. This stops casual
// impersonation (a program that took over the socket to collect the store key
// at the next unlock); a determined process running as the same user can still
// pass, which the README says.
func checkDaemon(c net.Conn, dirs paths.Dirs) error {
	uc, ok := c.(*net.UnixConn)
	if !ok {
		return nil
	}
	pid, uid, err := procinfo.Peer(uc)
	if err != nil {
		return fmt.Errorf("checking the sec daemon: %w", err)
	}
	if uid != os.Getuid() {
		return &Error{Msg: fmt.Sprintf("the process at %s belongs to another user; not talking to it", dirs.Sock), Code: proto.CodeError}
	}
	if !procinfo.Hardened(pid) {
		return &Error{Msg: fmt.Sprintf("the process at %s (pid %d) is not a hardened sec daemon; not talking to it. If it is an old daemon, stop it with `kill %d`", dirs.Sock, pid, pid), Code: proto.CodeError}
	}
	return nil
}

// Running reports whether a daemon answers on the socket, without starting one.
func Running(dirs paths.Dirs) bool {
	c, err := dial(dirs.Sock)
	if err != nil {
		return false
	}
	c.Close()
	return true
}

// Call is like Do but never starts the daemon.
func Call(dirs paths.Dirs, req *proto.Request) (*proto.Response, error) {
	if !Running(dirs) {
		return nil, &Error{Msg: "the sec daemon is not running", Code: proto.CodeError}
	}
	return Do(dirs, req)
}

func dial(sock string) (net.Conn, error) {
	return net.DialTimeout("unix", sock, 2*time.Second)
}

func waitDial(sock string, d time.Duration) (net.Conn, error) {
	deadline := time.Now().Add(d)
	for {
		c, err := dial(sock)
		if err == nil || time.Now().After(deadline) {
			return c, err
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// Start launches the daemon in the background: through the service manager if a
// sec service is installed, otherwise as a detached process.
func Start(dirs paths.Dirs) error {
	if startService() {
		if c, err := waitDial(dirs.Sock, 3*time.Second); err == nil {
			c.Close()
			return nil
		}
		// The service runs with a different environment (another socket or
		// store); start a daemon for this one.
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(dirs.State, 0o700); err != nil {
		return err
	}
	logf, err := os.OpenFile(dirs.DaemonLog(), os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	defer logf.Close()
	devnull, err := os.Open(os.DevNull)
	if err != nil {
		return err
	}
	defer devnull.Close()
	cmd := exec.Command(exe, "daemon")
	cmd.Env = daemonEnv()
	cmd.Dir = "/"
	cmd.Stdin, cmd.Stdout, cmd.Stderr = devnull, logf, logf
	// A new session, so the daemon outlives the shell or agent that started it.
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("starting the sec daemon: %w", err)
	}
	return cmd.Process.Release()
}

// daemonEnv is the environment for a daemon started by a command. It leaves out
// everything an agent may have put in the caller's environment.
func daemonEnv() []string {
	keep := []string{"HOME", "USER", "LOGNAME", "PATH", "LANG", "LC_ALL", "TMPDIR",
		"XDG_DATA_HOME", "XDG_STATE_HOME", "XDG_CONFIG_HOME", "XDG_RUNTIME_DIR",
		"SEC_STORE", "SEC_STATE", "SEC_CONFIG", "SEC_SOCK"}
	var env []string
	for _, k := range keep {
		if v, ok := os.LookupEnv(k); ok {
			env = append(env, k+"="+v)
		}
	}
	return env
}

// startService starts an installed service unit, if any.
func startService() bool {
	if os.Getenv("SEC_STORE") != "" || os.Getenv("SEC_SOCK") != "" {
		// A non-default store is served by its own daemon, not the service.
		return false
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return false
	}
	switch {
	case fileExists(filepath.Join(home, ".config/systemd/user/sec.service")):
		return exec.Command("systemctl", "--user", "start", "sec.service").Run() == nil
	case fileExists(filepath.Join(home, "Library/LaunchAgents", LaunchdLabel+".plist")):
		return exec.Command("launchctl", "kickstart", fmt.Sprintf("gui/%d/%s", os.Getuid(), LaunchdLabel)).Run() == nil
	}
	return false
}

// LaunchdLabel names the launchd agent on macOS.
const LaunchdLabel = "com.github.ricwo.sec"

func fileExists(p string) bool {
	_, err := os.Stat(p)
	return err == nil
}

// Stop asks a running daemon to exit.
//
// It returns once the daemon has exited. The daemon answers before it releases
// its locks, and a daemon started in between finds them taken and exits, which
// left the next command (or a service started right after) with no daemon.
func Stop(dirs paths.Dirs) error {
	if !Running(dirs) {
		return nil
	}
	if _, err := Do(dirs, &proto.Request{Op: proto.OpShutdown}); err != nil {
		return err
	}
	for _, lock := range []string{dirs.SockLock(), dirs.DaemonLock()} {
		if err := waitReleased(lock, 5*time.Second); err != nil {
			return err
		}
	}
	return nil
}

// waitReleased waits until no process holds the lock file at path.
func waitReleased(path string, timeout time.Duration) error {
	f, err := os.OpenFile(path, os.O_RDWR, 0)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer f.Close()
	deadline := time.Now().Add(timeout)
	for unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB) != nil {
		if time.Now().After(deadline) {
			return fmt.Errorf("the sec daemon did not exit within %s", timeout)
		}
		time.Sleep(20 * time.Millisecond)
	}
	return unix.Flock(int(f.Fd()), unix.LOCK_UN)
}
