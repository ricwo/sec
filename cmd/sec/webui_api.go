package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/ricwo/sec/internal/audit"
	"github.com/ricwo/sec/internal/client"
	"github.com/ricwo/sec/internal/proto"
	"github.com/ricwo/sec/internal/store"
)

// uiRequest holds the parameters of every API call; each uses some.
type uiRequest struct {
	Name    string   `json:"name"`
	Version string   `json:"version"` // the version an edit is based on
	Status  *string  `json:"status"`
	Note    *string  `json:"note"`
	Section *string  `json:"section"`
	Replace bool     `json:"replace"`
	Chars   int      `json:"chars"`
	Keep    string   `json:"keep"`
	Split   bool     `json:"split"`
	Heads   []string `json:"heads"`
	Pattern string   `json:"pattern"`
	Exact   bool     `json:"exact"` // Pattern is a whole name
	Agent   string   `json:"agent"`
	Since   string   `json:"since"`
	Limit   int      `json:"limit"`
	Lookups bool     `json:"lookups"` // requests that neither used nor changed anything too
}

var uiHandlers = map[string]func(*uiServer, *uiRequest) (any, error){
	"status":    (*uiServer).apiStatus,
	"list":      (*uiServer).apiList,
	"history":   (*uiServer).apiHistory,
	"edit":      (*uiServer).apiEdit,
	"remove":    (*uiServer).apiRemove,
	"clipboard": (*uiServer).apiClipboard,
	"copy":      (*uiServer).apiCopy,
	"paste":     (*uiServer).apiPaste,
	"conflicts": (*uiServer).apiConflicts,
	"resolve":   (*uiServer).apiResolve,
	"log":       (*uiServer).apiLog,
	"sync":      (*uiServer).apiSync,
}

type uiRemote struct {
	Name     string `json:"name"`
	LastSync string `json:"last_sync"`
}

type uiStatus struct {
	Running   bool       `json:"running"`
	Locked    bool       `json:"locked"`
	Host      string     `json:"host"`
	Conflicts []string   `json:"conflicts"`
	Problems  []string   `json:"problems"`
	Remotes   []uiRemote `json:"remotes"`
}

// apiStatus answers the page's regular check. It never starts the daemon, so a
// page left open does not bring back one the user stopped.
func (s *uiServer) apiStatus(*uiRequest) (any, error) {
	out := uiStatus{Host: hostname(), Conflicts: []string{}, Problems: []string{}, Remotes: []uiRemote{}}
	rs := loadRemotes(s.dirs)
	for _, n := range rs.names() {
		out.Remotes = append(out.Remotes, uiRemote{n, rs.Remotes[n].LastSync})
	}
	resp, err := client.Call(s.dirs, &proto.Request{Op: proto.OpStatus})
	if err != nil {
		if client.Running(s.dirs) {
			return nil, err
		}
		return out, nil
	}
	st := resp.Status
	out.Running, out.Locked = true, st.Locked
	out.Conflicts = append(out.Conflicts, st.Conflicts...)
	out.Problems = append(out.Problems, st.Problems...)
	return out, nil
}

// ask sends the daemon a request, logged as coming from the page.
func (s *uiServer) ask(req proto.Request) (*proto.Response, error) {
	req.Reason = "sec ui"
	return client.Do(s.dirs, &req)
}

type uiList struct {
	Items    []uiItem `json:"items"`
	LogStart string   `json:"log_start,omitempty"`
}

type uiItem struct {
	proto.Item
	Retired  bool   `json:"retired,omitempty"` // its status forbids handing it out
	LastUsed string `json:"last_used,omitempty"`
}

func (s *uiServer) apiList(*uiRequest) (any, error) {
	resp, err := s.ask(proto.Request{Op: proto.OpList, Long: true})
	if err != nil {
		return nil, err
	}
	out := uiList{Items: []uiItem{}}
	used := map[string]string{}
	err = s.withLog(func(lg *audit.Log) error {
		if used, err = lg.UsedKeys(time.Time{}); err != nil {
			return err
		}
		out.LogStart, err = lg.Start()
		return err
	})
	if err != nil {
		return nil, err
	}
	for _, it := range resp.List {
		out.Items = append(out.Items, uiItem{it, proto.Refused(it.Status), used[it.Name]})
	}
	return out, nil
}

func (s *uiServer) withLog(f func(*audit.Log) error) error {
	lg, err := audit.Open(s.dirs.AuditDB())
	if err != nil {
		return err
	}
	defer lg.Close()
	return f(lg)
}

func (s *uiServer) apiHistory(r *uiRequest) (any, error) {
	resp, err := s.ask(proto.Request{Op: proto.OpHistory, Name: r.Name})
	if err != nil {
		return nil, err
	}
	return resp.History, nil
}

// errChanged is an edit of something that has changed since the page read it.
type errChanged struct{ msg string }

func (e *errChanged) Error() string { return e.msg }

// apiEdit changes a secret's fields. The page's list may be older than a change
// made elsewhere (an agent marking a key as revoked, say), so the daemon makes
// the edit only if the page saw the current version.
func (s *uiServer) apiEdit(r *uiRequest) (any, error) {
	if r.Version == "" {
		return nil, errors.New("the running sec daemon is older than this page. Run `sec daemon --stop`, unlock again, and reload")
	}
	resp, err := s.ask(proto.Request{Op: proto.OpEdit, Name: r.Name, IfVersion: r.Version, Status: r.Status, Note: r.Note, Section: r.Section})
	if err != nil {
		if resp != nil && resp.Changed {
			return nil, &errChanged{err.Error()}
		}
		return nil, err
	}
	say("edited %s", sanitize(r.Name))
	return map[string]string{"message": resp.Message}, nil
}

func (s *uiServer) apiRemove(r *uiRequest) (any, error) {
	if _, err := s.ask(proto.Request{Op: proto.OpRemove, Name: r.Name, Note: r.Note}); err != nil {
		return nil, err
	}
	say("deleted %s", sanitize(r.Name))
	return struct{}{}, nil
}

func (s *uiServer) apiClipboard(*uiRequest) (any, error) { return s.clip("--peek") }

func (s *uiServer) apiCopy(r *uiRequest) (any, error) {
	// Names reach a command line here, so they must not look like options.
	if !store.ValidName(r.Name) {
		return nil, errors.New("not a valid name")
	}
	info, err := s.clip("--copy", r.Name, "--clear-after", s.clearAfter.String())
	if err != nil {
		return nil, err
	}
	say("copied %s to the clipboard", r.Name)
	return info, nil
}

func (s *uiServer) apiPaste(r *uiRequest) (any, error) {
	if !store.ValidName(r.Name) {
		return nil, fmt.Errorf("%q is not a valid name: use letters, digits and _, starting with a letter or _", r.Name)
	}
	args := []string{"--paste", r.Name, "--chars", strconv.Itoa(r.Chars)}
	if r.Replace {
		args = append(args, "--replace")
	}
	for _, f := range []struct {
		name string
		val  *string
	}{{"note", r.Note}, {"section", r.Section}} {
		if f.val != nil && *f.val != "" {
			args = append(args, "--"+f.name+"="+*f.val)
		}
	}
	if _, err := s.clip(args...); err != nil {
		return nil, err
	}
	say("stored %s from the clipboard", r.Name)
	return struct{}{}, nil
}

func (s *uiServer) apiConflicts(*uiRequest) (any, error) {
	resp, err := s.ask(proto.Request{Op: proto.OpConflicts})
	if err != nil {
		return nil, err
	}
	if resp.Conflicts == nil {
		resp.Conflicts = []proto.Conflict{}
	}
	return resp.Conflicts, nil
}

func (s *uiServer) apiResolve(r *uiRequest) (any, error) {
	if len(r.Heads) == 0 || r.Keep == "" {
		return nil, errors.New("choose the version to keep")
	}
	resp, err := s.ask(proto.Request{Op: proto.OpResolve, Name: r.Name, Keep: r.Keep, Split: r.Split, Heads: r.Heads})
	if err != nil {
		return nil, err
	}
	say("%s", sanitize(resp.Message))
	return map[string]string{"message": resp.Message}, nil
}

// uiEvent is an audit row without the parts the page does not show.
type uiEvent struct {
	Seq      int64  `json:"seq"`
	Time     string `json:"time"`
	Op       string `json:"op"`
	Key      string `json:"key,omitempty"`
	Outcome  string `json:"outcome"`
	Detail   string `json:"detail,omitempty"`
	Reason   string `json:"reason,omitempty"`
	Agent    string `json:"agent,omitempty"`
	Verified bool   `json:"verified,omitempty"`
	Session  string `json:"session,omitempty"`
	Where    string `json:"where,omitempty"`
	Branch   string `json:"branch,omitempty"`
	Command  string `json:"command,omitempty"`
	Process  string `json:"process,omitempty"`
	FromUI   bool   `json:"from_ui,omitempty"` // a `sec ui` process asked
}

// fromUI reports whether a request came from sec ui, going by the process the
// daemon observed. The reason would not do: a caller can give any.
func fromUI(e audit.Event) bool {
	exe, err := os.Executable()
	if err != nil {
		return false
	}
	var argv []string
	json.Unmarshal([]byte(e.Argv), &argv)
	return filepath.Base(strings.TrimSuffix(e.Exe, " (deleted)")) == filepath.Base(exe) && len(argv) > 1 && argv[1] == "ui"
}

type uiLog struct {
	Events []uiEvent `json:"events"`
	More   bool      `json:"more"` // older rows match too
	Agents []string  `json:"agents"`
}

func (s *uiServer) apiLog(r *uiRequest) (any, error) {
	f := audit.Filter{Key: r.Pattern, KeyExact: r.Exact, Agent: r.Agent}
	if !r.Lookups {
		f.NotOps = []string{proto.OpList, proto.OpHistory, proto.OpConflicts}
	}
	if r.Since != "" {
		t, err := parseSince(r.Since)
		if err != nil {
			return nil, err
		}
		f.Since = t
	}
	limit := min(max(r.Limit, 1), 2000)
	f.Limit = limit + 1
	out := uiLog{Events: []uiEvent{}, Agents: []string{}}
	err := s.withLog(func(lg *audit.Log) error {
		evs, err := lg.Query(f)
		if err != nil {
			return err
		}
		if len(evs) > limit {
			evs, out.More = evs[len(evs)-limit:], true
		}
		for i := len(evs) - 1; i >= 0; i-- { // newest first
			e := evs[i]
			out.Events = append(out.Events, uiEvent{
				Seq: e.Seq, Time: e.Time, Op: e.Op, Key: e.Key, Outcome: e.Outcome, Detail: e.Detail, Reason: e.Reason,
				Agent: e.Agent, Verified: e.Verified, Session: e.Session, Where: eventPath(e), Branch: e.Branch,
				Command: e.Parent, Process: fmt.Sprintf("pid %d %s", e.PeerPID, e.Exe), FromUI: fromUI(e),
			})
		}
		if r.Exact {
			return nil // about one secret; the page offers no choice of agents
		}
		agents, err := lg.Agents()
		out.Agents = append(out.Agents, agents...)
		return err
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

type uiSync struct {
	Output    string `json:"output"`
	OK        bool   `json:"ok"`
	Conflicts bool   `json:"conflicts"` // some are left to settle
}

// apiSync runs `sec sync` with every machine synced before. It runs in a session
// of its own, so neither sec nor ssh can ask anything on this terminal.
func (s *uiServer) apiSync(*uiRequest) (any, error) {
	if len(loadRemotes(s.dirs).Remotes) == 0 {
		return nil, errors.New("no machine to sync with yet. Run `sec sync HOST` once in a terminal")
	}
	exe, err := os.Executable()
	if err != nil {
		return nil, err
	}
	cmd := exec.Command(exe, "sync")
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	var out strings.Builder
	cmd.Stdout, cmd.Stderr = &out, &out
	cmd.WaitDelay = time.Second
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	timer := time.AfterFunc(2*time.Minute, func() {
		syscall.Kill(-cmd.Process.Pid, syscall.SIGTERM) // ssh too
	})
	err = cmd.Wait()
	if !timer.Stop() {
		return nil, errors.New("the sync took more than 2 minutes and was stopped. Try `sec sync` in a terminal")
	}
	var ee *exec.ExitError
	if err != nil && !errors.As(err, &ee) {
		return nil, err
	}
	code := cmd.ProcessState.ExitCode()
	say("synced")
	return uiSync{Output: strings.TrimSpace(out.String()), OK: code == 0, Conflicts: code == codeConflicts}, nil
}
