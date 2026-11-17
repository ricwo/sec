package daemon

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"syscall"

	"github.com/ricwo/sec/internal/agent"
	"github.com/ricwo/sec/internal/audit"
	"github.com/ricwo/sec/internal/procinfo"
)

// caller is everything the daemon knows about who sent a request.
type caller struct {
	pid, uid int
	// unknown is set when the caller could not be inspected: it exited, its
	// pid was reused, or it made itself unreadable. Values are not handed to
	// a caller nobody can identify.
	unknown    bool
	proc       procinfo.Proc
	parents    []procinfo.Proc
	command    string // what the parent process was running, usually the agent's shell command
	claimedCwd string
	agent      agent.Info
	repo       string
	branch     string
	reason     string
}

func inspectCaller(pid, uid int, started uint64, claimedCwd, reason string) *caller {
	c := &caller{pid: pid, uid: uid, reason: reason}
	c.proc = procinfo.Inspect(pid, agent.EnvKeys)
	c.unknown = c.proc.Exe == "" || started == 0 || c.proc.Start != started || procinfo.StartTime(pid) != started
	if c.proc.Cwd == "" && filepath.IsAbs(claimedCwd) && procinfo.CwdIsClaimed {
		// Where the OS does not tell (macOS), the caller's own word is used,
		// marked as such. Repository and branch are never derived from it.
		c.claimedCwd = claimedCwd
	}
	c.parents = procinfo.Ancestry(pid, 16)
	if c.proc.PPID > 0 {
		c.command = commandOf(procinfo.Inspect(c.proc.PPID, nil).Argv)
	}
	c.agent = agent.Detect(c.proc.Env, c.parents)
	if c.reason == "" {
		c.reason = c.proc.Env["SEC_REASON"]
	}
	c.repo, c.branch = gitInfo(c.proc.Cwd)
	return c
}

// event starts an audit row for this caller.
func (c *caller) event(op string) audit.Event {
	type anc struct {
		PID  int    `json:"pid"`
		Comm string `json:"comm,omitempty"`
		Exe  string `json:"exe,omitempty"`
	}
	chain := make([]anc, 0, len(c.parents))
	for _, p := range c.parents {
		chain = append(chain, anc{p.PID, p.Comm, p.Exe})
	}
	ancJSON, _ := json.Marshal(chain)
	env := map[string]string{}
	for k, v := range c.proc.Env {
		if k != "SEC_REASON" {
			env[k] = v
		}
	}
	envJSON := ""
	if len(env) > 0 {
		b, _ := json.Marshal(env)
		envJSON = string(b)
	}
	argv := ""
	if len(c.proc.Argv) > 0 {
		b, _ := json.Marshal(c.proc.Argv)
		argv = string(b)
	}
	return audit.Event{
		Op:           op,
		Reason:       c.reason,
		PeerPID:      c.pid,
		PeerUID:      c.uid,
		PeerStart:    c.proc.Start,
		Exe:          c.proc.Exe,
		Cwd:          cwdField(c),
		Argv:         argv,
		Parent:       c.command,
		Ancestry:     string(ancJSON),
		Repo:         c.repo,
		Branch:       c.branch,
		Agent:        c.agent.Name,
		AgentVersion: c.agent.Version,
		Session:      c.agent.Session,
		AgentPID:     c.agent.PID,
		Verified:     c.agent.Verified,
		Pane:         c.agent.Pane,
		Env:          envJSON,
	}
}

func cwdField(c *caller) string {
	if c.proc.Cwd == "" && c.claimedCwd != "" {
		return "(claimed) " + c.claimedCwd
	}
	return c.proc.Cwd
}

var shells = map[string]bool{"sh": true, "bash": true, "zsh": true, "dash": true, "fish": true, "ksh": true}

// commandOf turns a parent's argv into the command it was running. For a shell
// started with -c it is the script; agents that wrap commands in an eval (as
// Claude Code does) get the command inside.
func commandOf(argv []string) string {
	if len(argv) == 0 {
		return ""
	}
	if len(argv) >= 3 && shells[filepath.Base(argv[0])] && argv[1] == "-c" {
		s := argv[2]
		if i := strings.Index(s, "&& eval '"); i >= 0 {
			rest := s[i+len("&& eval '"):]
			if j := strings.LastIndex(rest, "' < /dev/null"); j >= 0 {
				rest = rest[:j]
			} else if j := strings.LastIndex(rest, "'"); j >= 0 {
				rest = rest[:j]
			}
			s = strings.ReplaceAll(rest, `'"'"'`, `'`)
		}
		return s
	}
	return strings.Join(argv, " ")
}

var redactPatterns = []struct {
	re   *regexp.Regexp
	repl string
}{
	{regexp.MustCompile(`(?i)(authorization:\s*(?:bearer|basic|token)\s+)[^\s'"\x00]+`), "${1}[redacted]"},
	{regexp.MustCompile(`(?i)((?:^|\s)--?(?:token|password|passwd|secret|api[-_]?key|key)(?:=|\s+))[^\s'"\x00]+`), "${1}[redacted]"},
	{regexp.MustCompile(`(?i)\b([A-Z0-9_]*(?:TOKEN|SECRET|PASSWORD|PASSWD|API_?KEY|COOKIE)[A-Z0-9_]*=)[^\s'"$\x00]+`), "${1}[redacted]"},
	{regexp.MustCompile(`\b(?:sk|pk|rk)-[A-Za-z0-9_-]{16,}`), "[redacted]"},
	{regexp.MustCompile(`\bgh[pousr]_[A-Za-z0-9]{20,}`), "[redacted]"},
	{regexp.MustCompile(`\bxox[abprs]-[A-Za-z0-9-]{10,}`), "[redacted]"},
	{regexp.MustCompile(`\bAKIA[0-9A-Z]{16}\b`), "[redacted]"},
}

// redactor removes secrets from text before it is logged: first every value the
// store holds (only sec knows those), then common token shapes.
type redactor struct {
	values []nameValue
}

type nameValue struct{ name, value string }

func newRedactor(values []nameValue) *redactor {
	r := &redactor{}
	seen := map[string]bool{}
	add := func(name, v string) {
		if len(v) >= 4 && !seen[v] {
			seen[v] = true
			r.values = append(r.values, nameValue{name, v})
		}
	}
	for _, nv := range values {
		add(nv.name, nv.value)
		// The forms a value takes when a tool quotes or encodes it.
		if b, err := json.Marshal(nv.value); err == nil {
			add(nv.name, string(b[1:len(b)-1]))
		}
		add(nv.name, url.QueryEscape(nv.value))
		add(nv.name, url.PathEscape(nv.value))
		add(nv.name, base64.StdEncoding.EncodeToString([]byte(nv.value)))
		add(nv.name, base64.RawStdEncoding.EncodeToString([]byte(nv.value)))
		add(nv.name, base64.URLEncoding.EncodeToString([]byte(nv.value)))
		add(nv.name, base64.RawURLEncoding.EncodeToString([]byte(nv.value)))
	}
	// Longest first, so a value containing another is replaced whole.
	sort.Slice(r.values, func(i, j int) bool { return len(r.values[i].value) > len(r.values[j].value) })
	return r
}

// applyJSONList redacts each element of a JSON list of strings (an argv)
// before it is encoded again, so escaping cannot hide a value.
func (r *redactor) applyJSONList(s string, max int) string {
	var list []string
	if s == "" || json.Unmarshal([]byte(s), &list) != nil {
		return r.apply(s, max)
	}
	for i := range list {
		list[i] = r.apply(list[i], 0)
	}
	b, _ := json.Marshal(list)
	out := string(b)
	if max > 0 && len(out) > max {
		out = out[:max] + "…"
	}
	return out
}

var placeholder = regexp.MustCompile(`\x00([A-Za-z0-9_]+)\x00`)

func (r *redactor) apply(s string, max int) string {
	if s == "" {
		return s
	}
	// Known values become NUL-delimited placeholders first, which the token
	// patterns skip, so they end up labelled with the secret's name.
	s = strings.ReplaceAll(s, "\x00", "")
	for _, nv := range r.values {
		s = strings.ReplaceAll(s, nv.value, "\x00"+nv.name+"\x00")
	}
	for _, p := range redactPatterns {
		s = p.re.ReplaceAllString(s, p.repl)
	}
	s = placeholder.ReplaceAllString(s, "[sec:$1]")
	if max > 0 && len(s) > max {
		s = s[:max] + "…"
	}
	return s
}

// gitInfo finds the repository (or worktree) containing dir and its branch.
func gitInfo(dir string) (repo, branch string) {
	if dir == "" {
		return "", ""
	}
	for d := dir; ; d = filepath.Dir(d) {
		dotgit := filepath.Join(d, ".git")
		fi, err := os.Stat(dotgit)
		if err == nil {
			gitdir := dotgit
			if !fi.IsDir() {
				b, err := readSmallRegular(dotgit)
				if err != nil {
					return d, ""
				}
				p, ok := strings.CutPrefix(strings.TrimSpace(string(b)), "gitdir: ")
				if !ok {
					return d, ""
				}
				if !filepath.IsAbs(p) {
					p = filepath.Join(d, p)
				}
				gitdir = p
			}
			head, err := readSmallRegular(filepath.Join(gitdir, "HEAD"))
			if err != nil {
				return d, ""
			}
			h := strings.TrimSpace(string(head))
			if ref, ok := strings.CutPrefix(h, "ref: refs/heads/"); ok {
				return d, ref
			}
			if len(h) >= 12 {
				return d, h[:12]
			}
			return d, h
		}
		if d == filepath.Dir(d) {
			return "", ""
		}
	}
}

// readSmallRegular reads at most 4 KiB from a regular file without blocking:
// the caller controls these paths and could point them at a FIFO or a device.
func readSmallRegular(path string) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, errors.New("not a regular file")
	}
	return io.ReadAll(io.LimitReader(f, 4096))
}
