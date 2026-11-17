//go:build darwin

package procinfo

import (
	"bytes"
	"encoding/binary"
	"net"
	"strings"

	"golang.org/x/sys/unix"
)

// Peer returns the pid and uid of the process connected to c, from
// LOCAL_PEERPID and LOCAL_PEERCRED.
func Peer(c *net.UnixConn) (pid, uid int, err error) {
	raw, err := c.SyscallConn()
	if err != nil {
		return 0, 0, err
	}
	var cerr error
	if err := raw.Control(func(fd uintptr) {
		pid, cerr = unix.GetsockoptInt(int(fd), unix.SOL_LOCAL, unix.LOCAL_PEERPID)
		if cerr != nil {
			return
		}
		var xu *unix.Xucred
		xu, cerr = unix.GetsockoptXucred(int(fd), unix.SOL_LOCAL, unix.LOCAL_PEERCRED)
		if cerr == nil {
			uid = int(xu.Uid)
		}
	}); err != nil {
		return 0, 0, err
	}
	return pid, uid, cerr
}

// Inspect reads the process table and kern.procargs2. The working directory is
// not available without libproc and is left empty.
func Inspect(pid int, envKeys []string) Proc {
	p := Proc{PID: pid, UID: -1}
	if kp, err := unix.SysctlKinfoProc("kern.proc.pid", pid); err == nil && kp.Proc.P_pid == int32(pid) {
		p.PPID = int(kp.Eproc.Ppid)
		p.UID = int(kp.Eproc.Ucred.Uid)
		p.Comm = cstr(kp.Proc.P_comm[:])
		p.Start = uint64(kp.Proc.P_starttime.Sec)*1e6 + uint64(kp.Proc.P_starttime.Usec)
		p.TTY = kp.Eproc.Tdev != -1
	}
	if buf, err := unix.SysctlRaw("kern.procargs2", pid); err == nil {
		exe, argv, env := parseProcargs(buf)
		p.Exe, p.Argv = exe, argv
		if len(envKeys) > 0 {
			p.Env = pickEnv(env, envKeys)
		}
	}
	return p
}

// CwdIsClaimed is true: the working directory is not read here, so the
// caller's own word is used, marked as claimed.
const CwdIsClaimed = true

// StartTime returns when pid started (microseconds since the epoch), or 0.
func StartTime(pid int) uint64 {
	kp, err := unix.SysctlKinfoProc("kern.proc.pid", pid)
	if err != nil || kp.Proc.P_pid != int32(pid) {
		return 0
	}
	return uint64(kp.Proc.P_starttime.Sec)*1e6 + uint64(kp.Proc.P_starttime.Usec)
}

// Hardened is not observable on macOS without privileges; it reports true.
func Hardened(pid int) bool { return true }

// Harden denies debuggers and disables core dumps.
func Harden() error {
	if err := unix.PtraceDenyAttach(); err != nil {
		return err
	}
	return unix.Setrlimit(unix.RLIMIT_CORE, &unix.Rlimit{})
}

// parseProcargs splits kern.procargs2: argc, the executable path, padding, argv
// and then the environment.
func parseProcargs(b []byte) (exe string, argv, env []string) {
	if len(b) < 4 {
		return "", nil, nil
	}
	argc := int(binary.LittleEndian.Uint32(b[:4]))
	b = b[4:]
	i := bytes.IndexByte(b, 0)
	if i < 0 {
		return "", nil, nil
	}
	exe, b = string(b[:i]), b[i:]
	b = bytes.TrimLeft(b, "\x00")
	for k := 0; k < argc && len(b) > 0; k++ {
		i := bytes.IndexByte(b, 0)
		if i < 0 {
			argv = append(argv, string(b))
			return exe, argv, nil
		}
		argv = append(argv, string(b[:i]))
		b = b[i+1:]
	}
	for len(b) > 0 {
		i := bytes.IndexByte(b, 0)
		if i <= 0 {
			break
		}
		env = append(env, string(b[:i]))
		b = b[i+1:]
	}
	return exe, argv, env
}

func cstr(b []byte) string {
	if i := bytes.IndexByte(b, 0); i >= 0 {
		b = b[:i]
	}
	return string(b)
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
