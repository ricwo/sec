package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/ricwo/sec/internal/paths"
)

// page is a running `sec ui` and a session with it.
type page struct {
	t       *testing.T
	cmd     *exec.Cmd
	host    string
	token   string
	session string
	log     *bytes.Buffer
}

// openUI starts `sec ui` and opens its link.
func openUI(m *machine, args ...string) *page {
	m.t.Helper()
	p := startUI(m, append(args, "--no-open")...)
	status, body := p.call("session", map[string]string{"token": p.token})
	var out struct{ Session string }
	if err := json.Unmarshal(body, &out); err != nil || status != http.StatusOK || out.Session == "" {
		m.t.Fatalf("opening a session: %d %s", status, body)
	}
	p.session = out.Session
	return p
}

func startUI(m *machine, args ...string) *page {
	m.t.Helper()
	p := &page{t: m.t, log: &bytes.Buffer{}}
	p.cmd = exec.Command(binary, append([]string{"ui"}, args...)...)
	p.cmd.Env = m.env
	p.cmd.Stderr = p.log
	// A process group of its own, so tests can send it what Ctrl-C would.
	p.cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	out, err := p.cmd.StdoutPipe()
	if err != nil {
		m.t.Fatal(err)
	}
	if err := p.cmd.Start(); err != nil {
		m.t.Fatal(err)
	}
	m.t.Cleanup(p.stop)
	line, err := bufio.NewReader(out).ReadString('\n')
	g := regexp.MustCompile(`^http://(127\.0\.0\.1:\d+)/#([0-9a-f]{64})\n$`).FindStringSubmatch(line)
	if g == nil {
		m.t.Fatalf("link: %q %v %s", line, err, p.log)
	}
	p.host, p.token = g[1], g[2]
	return p
}

// stop sends what Ctrl-C would and waits.
func (p *page) stop() {
	if p.cmd.ProcessState == nil {
		syscall.Kill(-p.cmd.Process.Pid, syscall.SIGINT)
		p.cmd.Wait()
	}
}

func (p *page) request(name string, body any) *http.Request {
	b, _ := json.Marshal(body)
	r, err := http.NewRequest("POST", "http://"+p.host+"/api/"+name, bytes.NewReader(b))
	if err != nil {
		p.t.Fatal(err)
	}
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Origin", "http://"+p.host)
	r.Header.Set("Authorization", "Bearer "+p.session)
	return r
}

func (p *page) do(r *http.Request) (int, []byte) {
	p.t.Helper()
	resp, err := http.DefaultClient.Do(r)
	if err != nil {
		p.t.Fatal(err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		p.t.Fatal(err)
	}
	return resp.StatusCode, b
}

func (p *page) call(name string, body any) (int, []byte) {
	p.t.Helper()
	return p.do(p.request(name, body))
}

func (p *page) ok(name string, body any) string {
	p.t.Helper()
	status, b := p.call(name, body)
	if status != http.StatusOK {
		p.t.Fatalf("%s: %d %s", name, status, b)
	}
	return string(b)
}

type params map[string]any

// version is the current version of a secret, as the page's list has it.
func (p *page) version(name string) string {
	p.t.Helper()
	var list struct {
		Items []struct{ Name, Version string }
	}
	if err := json.Unmarshal([]byte(p.ok("list", params{})), &list); err != nil {
		p.t.Fatal(err)
	}
	for _, it := range list.Items {
		if it.Name == name && it.Version != "" {
			return it.Version
		}
	}
	p.t.Fatalf("no version of %s", name)
	return ""
}

// fakeClipboard gives m a clipboard kept in a file, which it returns.
func fakeClipboard(m *machine) string {
	m.t.Helper()
	if runtime.GOOS != "linux" {
		m.t.Skip("the clipboard is replaced only on Linux; internal/clipboard tests the one on macOS")
	}
	clip := filepath.Join(m.root, "clip")
	bin := filepath.Join(m.root, "bin")
	os.MkdirAll(bin, 0o700)
	script := "#!/bin/sh\ncase \"$*\" in *-out*) cat '" + clip + "';; *) cat > '" + clip + "';; esac\n"
	if err := os.WriteFile(filepath.Join(bin, "xclip"), []byte(script), 0o700); err != nil {
		m.t.Fatal(err)
	}
	m.env = append(m.env, "PATH="+bin+":"+os.Getenv("PATH"), "DISPLAY=:0", "WAYLAND_DISPLAY=")
	return clip
}

func TestUIServesOnlyItsOwnPage(t *testing.T) {
	a := newMachine(t)
	a.ok(pass, "init", "--stdin")
	a.ok("sk-made-up-value", "add", "KEY")
	p := openUI(a)
	p.ok("list", params{})

	refused := func(why string, want int, change func(*http.Request)) {
		t.Helper()
		r := p.request("list", params{})
		change(r)
		if status, b := p.do(r); status != want || bytes.Contains(b, []byte("KEY")) {
			t.Errorf("%s: %d %s", why, status, b)
		}
	}
	// A website that points its own name at 127.0.0.1 (DNS rebinding).
	refused("another host name", http.StatusForbidden, func(r *http.Request) { r.Host = "evil.example" })
	refused("another port's page", http.StatusForbidden, func(r *http.Request) { r.Host = "127.0.0.1:1" })
	refused("localhost", http.StatusForbidden, func(r *http.Request) { r.Host = strings.Replace(p.host, "127.0.0.1", "localhost", 1) })
	// A website, or another local server's page, sending requests here.
	refused("another origin", http.StatusForbidden, func(r *http.Request) { r.Header.Set("Origin", "https://evil.example") })
	refused("a dev server's origin", http.StatusForbidden, func(r *http.Request) { r.Header.Set("Origin", "http://127.0.0.1:3000") })
	refused("no origin", http.StatusForbidden, func(r *http.Request) { r.Header.Del("Origin") })
	refused("a form post", http.StatusUnsupportedMediaType, func(r *http.Request) { r.Header.Set("Content-Type", "text/plain") })
	refused("a GET", http.StatusMethodNotAllowed, func(r *http.Request) { r.Method = "GET" })
	// Another program on this machine.
	refused("no session", http.StatusUnauthorized, func(r *http.Request) { r.Header.Del("Authorization") })
	refused("a wrong session", http.StatusUnauthorized, func(r *http.Request) { r.Header.Set("Authorization", "Bearer "+p.token) })
	refused("an empty session", http.StatusUnauthorized, func(r *http.Request) { r.Header.Set("Authorization", "Bearer ") })

	// The link works once, and a second try is reported in the terminal.
	if status, b := p.call("session", params{"token": p.token}); status != http.StatusUnauthorized {
		t.Fatalf("the link worked twice: %d %s", status, b)
	}
	p.stop()
	if !strings.Contains(p.log.String(), "opened a second time") {
		t.Fatalf("log: %s", p.log)
	}

	// Before the link is opened, no session key works, not even an empty one.
	p = startUI(a, "--no-open")
	if status, _ := p.call("list", params{}); status != http.StatusUnauthorized {
		t.Fatalf("without a session: %d", status)
	}
	if status, _ := p.call("session", params{"token": ""}); status != http.StatusUnauthorized {
		t.Fatalf("empty token: %d", status)
	}
	if status, _ := p.call("session", params{"token": p.token[:63]}); status != http.StatusUnauthorized {
		t.Fatalf("short token: %d", status)
	}
	if status, _ := p.call("session", params{"token": p.token}); status != http.StatusOK {
		t.Fatalf("a wrong guess used up the link: %d", status)
	}

	// The page itself loads, and nothing outside it is served.
	resp, err := http.Get("http://" + p.host + "/")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || !bytes.Contains(b, []byte(`id="root"`)) || !strings.Contains(resp.Header.Get("Content-Security-Policy"), "default-src 'none'") {
		t.Fatalf("page: %d %v", resp.StatusCode, resp.Header)
	}
	for _, path := range []string{"/../../../etc/passwd", "/assets", "/%2e%2e/webui.go", "/nope"} {
		r, _ := http.NewRequest("GET", "http://"+p.host+path, nil)
		if status, b := p.do(r); status != http.StatusNotFound {
			t.Errorf("%s: %d %.40s", path, status, b)
		}
	}
}

func TestUINeverSendsValues(t *testing.T) {
	a := newMachine(t)
	clip := fakeClipboard(a)
	a.ok(pass, "init", "--stdin")
	const first, second, third = "sk-made-up-first-value", "sk-made-up-second-value", "sk-made-up-third-value"
	a.ok(first, "add", "KEY", "--note", "a note")
	a.ok(second, "add", "OTHER")
	p := openUI(a)

	var all strings.Builder
	call := func(name string, body any) string {
		t.Helper()
		out := p.ok(name, body)
		all.WriteString(out)
		return out
	}
	if out := call("list", params{}); !strings.Contains(out, `"name":"KEY"`) || !strings.Contains(out, "a note") {
		t.Fatalf("list: %s", out)
	}
	call("copy", params{"name": "KEY"})
	if b, _ := os.ReadFile(clip); string(b) != first {
		t.Fatalf("clipboard: %q", b)
	}
	os.WriteFile(clip, []byte("  "+third+"\n"), 0o600)
	if out := call("clipboard", params{}); !strings.Contains(out, `"chars":22`) {
		t.Fatalf("clipboard: %s", out)
	}
	call("paste", params{"name": "PASTED", "chars": len(third), "note": "from a test", "section": "vendor"})
	if got := a.ok("", "get", "PASTED"); got != third {
		t.Fatalf("stored %q", got)
	}
	// What is stored is what the user was told about.
	os.WriteFile(clip, []byte("something else by now"), 0o600)
	if status, b := p.call("paste", params{"name": "LATE", "chars": len(third)}); status == 200 || !bytes.Contains(b, []byte("changed")) {
		t.Fatalf("pasted a changed clipboard: %d %s", status, b)
	}
	os.WriteFile(clip, []byte(second), 0o600)
	if status, _ := p.call("paste", params{"name": "KEY", "chars": len(second)}); status == 200 {
		t.Fatal("replaced a value without being asked to")
	}
	call("paste", params{"name": "KEY", "chars": len(second), "replace": true})
	if got := a.ok("", "get", "KEY"); got != second {
		t.Fatalf("replaced with %q", got)
	}
	call("edit", params{"name": "KEY", "version": p.version("KEY"), "note": "changed"})
	call("history", params{"name": "KEY"})
	call("status", params{})
	call("conflicts", params{})
	if out := call("log", params{"limit": 100, "lookups": true}); !strings.Contains(out, "copied in sec ui") || !strings.Contains(out, "pasted in sec ui") {
		t.Fatalf("log: %s", out)
	}
	// Whether the page asked goes by the process, whatever reason a caller gives.
	a.ok("", "get", "PASTED", "--reason", "copied in sec ui")
	var log struct {
		Events []struct {
			Key, Op, Reason string
			FromUI          bool `json:"from_ui"`
		}
	}
	if err := json.Unmarshal([]byte(call("log", params{"limit": 100})), &log); err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, e := range log.Events {
		if e.Op == "get" && e.Reason == "copied in sec ui" {
			seen[e.Key] = e.FromUI
		}
	}
	if fromPage, ok := seen["KEY"]; !ok || !fromPage {
		t.Fatalf("a copy made in the page is not marked as such: %v", seen)
	}
	if fromPage, ok := seen["PASTED"]; !ok || fromPage {
		t.Fatalf("a command passed for the page: %v", seen)
	}
	if out := call("log", params{"limit": 100}); strings.Contains(out, `"op":"ls"`) || !strings.Contains(out, `"op":"replace"`) {
		t.Fatalf("log without lookups: %s", out)
	}
	if out := call("log", params{"limit": 100, "pattern": "KEY", "exact": true}); strings.Contains(out, "PASTED") || !strings.Contains(out, `"key":"KEY"`) {
		t.Fatalf("log of one secret: %s", out)
	}
	call("remove", params{"name": "OTHER"})
	a.code(1, "", "get", "OTHER")
	p.stop()
	all.WriteString(p.log.String())
	for _, v := range []string{first, second, third} {
		if strings.Contains(all.String(), v) {
			t.Fatal("a value reached the page or the terminal")
		}
	}
	// Retired secrets and odd names are refused, and nothing is copied.
	p = openUI(a)
	a.ok("", "edit", "KEY", "--status", "REVOKED")
	os.WriteFile(clip, []byte("untouched"), 0o600)
	for _, name := range []string{"KEY", "NOPE", "--peek", "../KEY", ""} {
		if status, b := p.call("copy", params{"name": name}); status == 200 {
			t.Fatalf("copied %q: %s", name, b)
		}
	}
	a.ok("", "lock")
	if status, b := p.call("copy", params{"name": "PASTED"}); status == 200 || !bytes.Contains(b, []byte(`"code":3`)) {
		t.Fatalf("copied while locked: %d %s", status, b)
	}
	if b, _ := os.ReadFile(clip); string(b) != "untouched" {
		t.Fatalf("clipboard: %q", b)
	}
}

func TestUIClearsTheClipboard(t *testing.T) {
	a := newMachine(t)
	clip := fakeClipboard(a)
	a.ok(pass, "init", "--stdin")
	a.ok("sk-made-up-value", "add", "KEY")
	on := func() string { b, _ := os.ReadFile(clip); return string(b) }
	eventually := func(want string) {
		t.Helper()
		for deadline := time.Now().Add(10 * time.Second); on() != want; time.Sleep(20 * time.Millisecond) {
			if time.Now().After(deadline) {
				t.Fatalf("the clipboard holds %d characters, want %d", len(on()), len(want))
			}
		}
	}
	// After a while.
	p := openUI(a, "--clear-after", "1s")
	p.ok("copy", params{"name": "KEY"})
	eventually("sk-made-up-value")
	eventually("")
	// Something copied since stays.
	p.ok("copy", params{"name": "KEY"})
	os.WriteFile(clip, []byte("mine"), 0o600)
	time.Sleep(1500 * time.Millisecond)
	if on() != "mine" {
		t.Fatalf("cleared what was copied later: %q", on())
	}
	p.stop()
	// At once when sec ui stops: on Ctrl-C, and when only it is told to.
	for _, sig := range []syscall.Signal{syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP} {
		p = openUI(a, "--clear-after", "1h")
		p.ok("copy", params{"name": "KEY"})
		eventually("sk-made-up-value")
		p.cmd.Process.Signal(sig)
		p.cmd.Wait()
		if on() != "" {
			t.Fatalf("%v left the value on the clipboard", sig)
		}
	}
}

func TestUIConflictsAndSync(t *testing.T) {
	a := newMachine(t)
	a.ok(pass, "init", "--stdin")
	a.ok("v0", "add", "KEY")
	p := openUI(a)
	if status, b := p.call("sync", params{}); status == 200 || !bytes.Contains(b, []byte("no machine to sync with")) {
		t.Fatalf("sync with nobody: %d %s", status, b)
	}
	b := newMachine(t)
	b.ok(pass, "init", "--from", a.store(), "--stdin")
	a.ok("v-from-a", "add", "KEY", "--replace")
	b.ok("v-from-b", "add", "KEY", "--replace")
	a.run("", "sync", b.store())
	if out := p.ok("sync", params{}); !strings.Contains(out, `"conflicts":true`) {
		t.Fatalf("sync: %s", out)
	}
	var cs []struct {
		Name  string
		Heads []struct{ ID string }
	}
	if err := json.Unmarshal([]byte(p.ok("conflicts", params{})), &cs); err != nil || len(cs) != 1 || len(cs[0].Heads) != 2 {
		t.Fatalf("conflicts: %v %v", cs, err)
	}
	if status, _ := p.call("resolve", params{"name": "KEY", "keep": cs[0].Heads[1].ID}); status == 200 {
		t.Fatal("settled a conflict without saying which versions were shown")
	}
	p.ok("resolve", params{"name": "KEY", "keep": cs[0].Heads[1].ID, "heads": []string{cs[0].Heads[0].ID, cs[0].Heads[1].ID}})
	if got := a.ok("", "get", "KEY"); got != "v-from-a" {
		t.Fatalf("kept %q", got)
	}
	if out := p.ok("sync", params{}); !strings.Contains(out, `"ok":true`) {
		t.Fatalf("sync: %s", out)
	}
	if got := b.ok("", "get", "KEY"); got != "v-from-a" {
		t.Fatalf("after sync: %q", got)
	}
	// The status check never starts the daemon.
	a.ok("", "daemon", "--stop")
	if out := p.ok("status", params{}); !strings.Contains(out, `"running":false`) {
		t.Fatalf("status: %s", out)
	}
	if errs := a.code(3, "", "get", "KEY"); !strings.Contains(errs, "locked") {
		t.Fatalf("get: %s", errs)
	}
}

// Some openers run the browser itself, and return when it is closed.
func TestUIServesWhileTheBrowserRuns(t *testing.T) {
	a := newMachine(t)
	fakeClipboard(a) // also a desktop, as far as sec can tell
	a.ok(pass, "init", "--stdin")
	opened := filepath.Join(a.root, "opened")
	opener := filepath.Join(a.root, "bin", "xdg-open")
	os.WriteFile(opener, []byte("#!/bin/sh\nprintf %s \"$1\" > '"+opened+"'\nexec sleep 60\n"), 0o700)
	cmd := exec.Command(binary, "ui")
	cmd.Env = a.env
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { cmd.Process.Signal(syscall.SIGTERM); cmd.Wait() }()
	var link []byte
	for deadline := time.Now().Add(10 * time.Second); len(link) == 0 && time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
		link, _ = os.ReadFile(opened)
	}
	host, token, ok := strings.Cut(strings.TrimPrefix(string(link), "http://"), "/#")
	if !ok {
		t.Fatalf("opened %q", link)
	}
	http.DefaultClient.Timeout = 5 * time.Second
	defer func() { http.DefaultClient.Timeout = 0 }()
	p := &page{t: t, host: host}
	if status, b := p.call("session", params{"token": token}); status != http.StatusOK {
		t.Fatalf("session: %d %s", status, b)
	}

	// An opener that fails leaves the link for the user.
	os.WriteFile(opener, []byte("#!/bin/sh\nexit 3\n"), 0o700)
	if p := startUI(a); p.token == "" {
		t.Fatal("no link")
	}
}

// The page's list may be older than a change made elsewhere. An edit based on
// it is refused, so that it cannot undo a revocation or overwrite a note.
func TestUIEditIsRefusedAfterAChangeElsewhere(t *testing.T) {
	a := newMachine(t)
	a.ok(pass, "init", "--stdin")
	a.ok("sk-made-up-value", "add", "KEY", "--note", "old", "--status", "ADDED")
	p := openUI(a)
	old := p.version("KEY")
	a.ok("", "edit", "KEY", "--status", "REVOKED", "--note", "leaked")
	for _, change := range []params{{"status": "ACTIVE"}, {"note": "mine"}, {"section": "mine"}} {
		change["name"], change["version"] = "KEY", old
		if status, b := p.call("edit", change); status != http.StatusConflict {
			t.Fatalf("%v: %d %s", change, status, b)
		}
	}
	if status, b := p.call("edit", params{"name": "KEY", "status": "ACTIVE"}); status == http.StatusOK {
		t.Fatalf("edited without a version: %s", b)
	}
	a.code(2, "", "get", "KEY")
	if ls := a.ok("", "ls", "KEY"); !strings.Contains(ls, "REVOKED") || !strings.Contains(ls, "leaked") {
		t.Fatalf("ls: %s", ls)
	}
	// Having seen the change, it goes through, and leaves the other fields alone.
	p.ok("edit", params{"name": "KEY", "version": p.version("KEY"), "note": "mine"})
	if ls := a.ok("", "ls", "KEY"); !strings.Contains(ls, "REVOKED") || !strings.Contains(ls, "mine") {
		t.Fatalf("ls: %s", ls)
	}
	// A change that arrives with a sync counts as well.
	b := newMachine(t)
	b.ok(pass, "init", "--from", a.store(), "--stdin")
	old = p.version("KEY")
	b.ok("", "edit", "KEY", "--note", "from b")
	a.ok("", "sync", b.store())
	if status, out := p.call("edit", params{"name": "KEY", "version": old, "status": "ACTIVE"}); status != http.StatusConflict {
		t.Fatalf("after a sync: %d %s", status, out)
	}
	// The command line keeps editing whatever is there.
	a.ok("", "edit", "KEY", "--note", "from the terminal")
}

func TestUIStopsWhenUnused(t *testing.T) {
	ctx, stop := context.WithCancel(context.Background())
	defer stop()
	s := newUIServer(ctx, paths.Dirs{State: t.TempDir()}, "127.0.0.1:1", 300*time.Millisecond, time.Second)
	s.session = "key"
	go s.watchIdle(stop)
	// The page's own status check does not count as use.
	for start := time.Now(); ctx.Err() == nil; time.Sleep(20 * time.Millisecond) {
		r := httptest.NewRequest("POST", "http://127.0.0.1:1/api/status", strings.NewReader("{}"))
		r.Header.Set("Origin", "http://127.0.0.1:1")
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Authorization", "Bearer key")
		w := httptest.NewRecorder()
		s.ServeHTTP(w, r)
		if w.Code != http.StatusOK {
			t.Fatalf("status: %d %s", w.Code, w.Body)
		}
		if time.Since(start) > 5*time.Second {
			t.Fatal("still running")
		}
	}
}
