// Package procinfo identifies the process on the other end of the daemon socket
// and the processes it descends from.
//
// The peer's pid and uid come from the kernel and cannot be forged. Everything
// read about the process afterwards (its executable, arguments, environment and
// parents) can be arranged by a process running as the same user, so sec records
// it as evidence for the audit log, not as proof.
package procinfo

// Proc is what could be read about one process. Fields that could not be read
// are left empty.
type Proc struct {
	PID   int               `json:"pid"`
	PPID  int               `json:"ppid,omitempty"`
	UID   int               `json:"uid"`
	Start uint64            `json:"start,omitempty"` // start time, opaque; with PID it identifies the process
	Comm  string            `json:"comm,omitempty"`
	Exe   string            `json:"exe,omitempty"`
	Cwd   string            `json:"cwd,omitempty"`
	Argv  []string          `json:"argv,omitempty"`
	Env   map[string]string `json:"-"`
	TTY   bool              `json:"tty,omitempty"`
}

// Ancestry returns the parents of pid, nearest first, stopping at init or after
// max processes. Environment and arguments are not read for parents.
func Ancestry(pid, max int) []Proc {
	var out []Proc
	seen := map[int]bool{pid: true}
	cur := Inspect(pid, nil)
	for len(out) < max && cur.PPID > 1 && !seen[cur.PPID] {
		seen[cur.PPID] = true
		p := Inspect(cur.PPID, nil)
		p.Argv = nil
		out = append(out, p)
		cur = p
	}
	return out
}
