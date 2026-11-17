package daemon

import (
	"io"
	"log"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ricwo/sec/internal/agent"
	"github.com/ricwo/sec/internal/audit"
	"github.com/ricwo/sec/internal/paths"
	"github.com/ricwo/sec/internal/procinfo"
	"github.com/ricwo/sec/internal/proto"
	"github.com/ricwo/sec/internal/store"
)

type fixture struct {
	s        *Server
	identity string
	dirs     paths.Dirs
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	root := t.TempDir()
	dirs := paths.Dirs{Store: filepath.Join(root, "store"), State: filepath.Join(root, "state"), Config: filepath.Join(root, "config")}
	dirs.Sock = filepath.Join(dirs.State, "sock")
	id, rcp, err := store.GenerateIdentity()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.Create(dirs.Store, rcp); err != nil {
		t.Fatal(err)
	}
	s, err := New(dirs, "test", log.New(io.Discard, "", 0))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.log.Close() })
	return &fixture{s: s, identity: id, dirs: dirs}
}

var agentCaller = func() *caller {
	return &caller{
		pid: 4242, uid: os.Getuid(),
		proc:    procinfo.Proc{PID: 4242, Exe: "/usr/bin/curl", Cwd: "/work", Argv: []string{"sec", "run", "OPENAI_API_KEY", "--", "curl"}},
		command: `curl -H "Authorization: Bearer sk-live-abcdefghijklmnopqrstu" https://api.example.com`,
		agent:   agent.Info{Name: "claude-code", Session: "sess-1", Verified: true},
	}
}

func (f *fixture) do(t *testing.T, req *proto.Request) *proto.Response {
	t.Helper()
	return f.s.Handle(req, agentCaller)
}

func ptr(s string) *string { return &s }

func (f *fixture) unlock(t *testing.T) {
	t.Helper()
	if r := f.do(t, &proto.Request{Op: proto.OpUnlock, Identity: f.identity}); !r.OK {
		t.Fatalf("unlock: %s", r.Error)
	}
}

func TestLockedRefusesValuesAndLogs(t *testing.T) {
	f := newFixture(t)
	r := f.do(t, &proto.Request{Op: proto.OpGet, Specs: []string{"A"}})
	if r.OK || r.Code != proto.CodeLocked {
		t.Fatalf("expected locked, got %+v", r)
	}
	evs, _ := f.s.log.Query(audit.Filter{})
	if len(evs) != 1 || evs[0].Outcome != audit.Locked || evs[0].Agent != "claude-code" || evs[0].Session != "sess-1" {
		t.Fatalf("audit: %+v", evs)
	}
}

func TestWrongIdentityRejected(t *testing.T) {
	f := newFixture(t)
	other, _, _ := store.GenerateIdentity()
	r := f.do(t, &proto.Request{Op: proto.OpUnlock, Identity: other})
	if r.OK {
		t.Fatal("a key from another store unlocked this one")
	}
}

func TestAddGetRunAndAudit(t *testing.T) {
	f := newFixture(t)
	f.unlock(t)
	if r := f.do(t, &proto.Request{Op: proto.OpAdd, Name: "OPENAI_API_KEY", Value: ptr("sk-live-abcdefghijklmnopqrstu"), Note: ptr("prod")}); !r.OK {
		t.Fatal(r.Error)
	}
	if r := f.do(t, &proto.Request{Op: proto.OpAdd, Name: "OPENAI_API_KEY", Value: ptr("x")}); r.OK {
		t.Fatal("add over an existing secret without --replace")
	}
	if r := f.do(t, &proto.Request{Op: proto.OpAdd, Name: "openai_api_key", Value: ptr("x")}); r.OK {
		t.Fatal("name differing only in case accepted")
	}
	r := f.do(t, &proto.Request{Op: proto.OpRun, Specs: []string{"OPENAI_API_KEY", "ALIAS=OPENAI_API_KEY"}, Reason: "tests"})
	if !r.OK || len(r.Values) != 2 || r.Values[1].Target != "ALIAS" || r.Values[1].Value != "sk-live-abcdefghijklmnopqrstu" {
		t.Fatalf("run: %+v", r)
	}
	evs, _ := f.s.log.Query(audit.Filter{Op: proto.OpRun})
	if len(evs) != 2 || evs[0].Request != evs[1].Request {
		t.Fatalf("expected two rows for one request: %+v", evs)
	}
	e := evs[0]
	if e.Reason != "tests" || e.ValueFP == "" || e.Version == "" || !e.Verified {
		t.Fatalf("row: %+v", e)
	}
	// The value appears in the caller's command; the log must not keep it.
	if strings.Contains(e.Parent, "sk-live") || !strings.Contains(e.Parent, "[sec:OPENAI_API_KEY]") {
		t.Fatalf("parent command not redacted: %q", e.Parent)
	}
	if _, _, err := f.s.log.Verify(); err != nil {
		t.Fatal(err)
	}
}

func TestAllOrNothing(t *testing.T) {
	f := newFixture(t)
	f.unlock(t)
	f.do(t, &proto.Request{Op: proto.OpAdd, Name: "A", Value: ptr("a")})
	r := f.do(t, &proto.Request{Op: proto.OpRun, Specs: []string{"A", "MISSING"}})
	if r.OK || len(r.Values) != 0 || r.Code != proto.CodeNotFound {
		t.Fatalf("partial request served: %+v", r)
	}
	evs, _ := f.s.log.Query(audit.Filter{Op: proto.OpRun})
	for _, e := range evs {
		if e.Outcome == audit.OK {
			t.Fatalf("a secret that was not handed out is logged as served: %+v", e)
		}
	}
}

func TestInactiveRefused(t *testing.T) {
	f := newFixture(t)
	f.unlock(t)
	f.do(t, &proto.Request{Op: proto.OpAdd, Name: "OLD", Value: ptr("v")})
	f.do(t, &proto.Request{Op: proto.OpEdit, Name: "OLD", Status: ptr("inactive")})
	r := f.do(t, &proto.Request{Op: proto.OpGet, Specs: []string{"OLD"}})
	if r.OK || r.Code != proto.CodeRefused {
		t.Fatalf("inactive secret served: %+v", r)
	}
}

func TestAuditFailureFailsClosed(t *testing.T) {
	f := newFixture(t)
	f.unlock(t)
	f.do(t, &proto.Request{Op: proto.OpAdd, Name: "A", Value: ptr("a")})
	f.s.log.Close()
	r := f.do(t, &proto.Request{Op: proto.OpGet, Specs: []string{"A"}})
	if r.OK || len(r.Values) != 0 {
		t.Fatalf("value handed out without an audit record: %+v", r)
	}
}

func TestLockForgetsValues(t *testing.T) {
	f := newFixture(t)
	f.unlock(t)
	f.do(t, &proto.Request{Op: proto.OpAdd, Name: "A", Value: ptr("a")})
	f.do(t, &proto.Request{Op: proto.OpLock})
	for _, v := range f.s.cache {
		if v.Body != nil {
			t.Fatal("decrypted body kept after lock")
		}
	}
	r := f.do(t, &proto.Request{Op: proto.OpList})
	if !r.OK || len(r.List) != 1 || r.List[0].Status != "(locked)" {
		t.Fatalf("locked listing: %+v", r)
	}
}

func TestResolveSplit(t *testing.T) {
	f := newFixture(t)
	f.unlock(t)
	k := f.s.keys
	v1, _ := f.s.st.Write(k, "TOKEN", nil, store.OpSet, "h1", "", store.Body{Value: "base"})
	f.s.st.Write(k, "TOKEN", []string{v1.ID}, store.OpSet, "h1", "", store.Body{Value: "one"})
	f.s.st.Write(k, "TOKEN", []string{v1.ID}, store.OpSet, "h2", "", store.Body{Value: "two"})
	c := f.do(t, &proto.Request{Op: proto.OpConflicts})
	if len(c.Conflicts) != 1 || len(c.Conflicts[0].Heads) != 2 {
		t.Fatalf("conflicts: %+v", c.Conflicts)
	}
	r := f.do(t, &proto.Request{Op: proto.OpResolve, Name: "TOKEN", Keep: "newest", Split: true})
	if !r.OK {
		t.Fatal(r.Error)
	}
	got := map[string]string{}
	for _, n := range []string{"TOKEN", "TOKEN__2"} {
		g := f.do(t, &proto.Request{Op: proto.OpGet, Specs: []string{n}})
		if !g.OK {
			t.Fatalf("get %s: %s", n, g.Error)
		}
		got[n] = g.Values[0].Value
	}
	if got["TOKEN"] != "two" || got["TOKEN__2"] != "one" {
		t.Fatalf("after split: %v", got)
	}
	if c := f.do(t, &proto.Request{Op: proto.OpConflicts}); len(c.Conflicts) != 0 {
		t.Fatal("conflict remains")
	}
}

func TestImportIsIdempotent(t *testing.T) {
	f := newFixture(t)
	f.unlock(t)
	entries := []proto.ImportEntry{{Name: "A", Value: "1", Status: "ACTIVE"}, {Name: "B", Value: "2", Status: "INACTIVE"}}
	r := f.do(t, &proto.Request{Op: proto.OpImport, Entries: entries})
	if len(r.Import.Added) != 2 {
		t.Fatalf("first import: %+v", r.Import)
	}
	r = f.do(t, &proto.Request{Op: proto.OpImport, Entries: entries})
	if len(r.Import.Same) != 2 || len(r.Import.Added) != 0 {
		t.Fatalf("second import: %+v", r.Import)
	}
	entries[0].Value = "changed"
	r = f.do(t, &proto.Request{Op: proto.OpImport, Entries: entries})
	if len(r.Import.Differs) != 1 {
		t.Fatalf("changed value should be left alone without --replace: %+v", r.Import)
	}
}

func TestStoreMismatchRefused(t *testing.T) {
	f := newFixture(t)
	r := f.s.Handle(&proto.Request{Op: proto.OpStatus, Store: t.TempDir()}, agentCaller)
	if r.OK || !strings.Contains(r.Error, "serves") {
		t.Fatalf("expected store mismatch, got %+v", r)
	}
}

func TestCommandOf(t *testing.T) {
	claude := []string{"/usr/bin/zsh", "-c", `source /x/snapshot.sh 2>/dev/null || true && eval 'curl -H "x: $(sec get A)" https://e'"'"'x'"'"'' < /dev/null && pwd -P >| /tmp/cwd`}
	if got := commandOf(claude); got != `curl -H "x: $(sec get A)" https://e'x'` {
		t.Fatalf("got %q", got)
	}
	if got := commandOf([]string{"python3", "job.py"}); got != "python3 job.py" {
		t.Fatalf("got %q", got)
	}
}

func TestRedactor(t *testing.T) {
	r := newRedactor(map[string]string{"SHORT": "abc", "K": "secret-value-1"})
	got := r.apply(`echo secret-value-1 abc; curl --token tok123 -H "Authorization: Bearer xyz" API_KEY=hunter2 ghp_aaaaaaaaaaaaaaaaaaaaaaaa`, 0)
	for _, leak := range []string{"secret-value-1", "tok123", "xyz", "hunter2", "ghp_aaaa"} {
		if strings.Contains(got, leak) {
			t.Fatalf("%q leaked in %q", leak, got)
		}
	}
	if !strings.Contains(got, "[sec:K]") || !strings.Contains(got, "abc") {
		t.Fatalf("got %q", got)
	}
}
