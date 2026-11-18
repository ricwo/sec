package main

import (
	"bytes"
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"filippo.io/age"
	"golang.org/x/sys/unix"

	"github.com/ricwo/sec/internal/store"
)

var binary string

func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "sec-e2e-bin")
	if err != nil {
		panic(err)
	}
	binary = filepath.Join(dir, "sec")
	if out, err := exec.Command("go", "build", "-o", binary, ".").CombinedOutput(); err != nil {
		panic(string(out))
	}
	code := m.Run()
	os.RemoveAll(dir)
	os.Exit(code)
}

// machine is one isolated sec installation.
type machine struct {
	t    *testing.T
	root string
	env  []string
}

func newMachine(t *testing.T) *machine {
	t.Helper()
	// Unix socket paths are short-limited, so keep the root short.
	root, err := os.MkdirTemp("", "sec")
	if err != nil {
		t.Fatal(err)
	}
	m := &machine{t: t, root: root}
	m.env = append(os.Environ(),
		"SEC_STORE="+filepath.Join(root, "store"),
		"SEC_STATE="+filepath.Join(root, "state"),
		"SEC_CONFIG="+filepath.Join(root, "config"),
		"SEC_SOCK="+filepath.Join(root, "s.sock"),
		"NO_COLOR=1",
	)
	t.Cleanup(func() {
		m.run("", "daemon", "--stop")
		os.RemoveAll(root)
	})
	return m
}

func (m *machine) store() string { return filepath.Join(m.root, "store") }

// run executes sec with stdin and returns stdout, stderr and the exit code.
func (m *machine) run(stdin string, args ...string) (string, string, int) {
	cmd := exec.Command(binary, args...)
	cmd.Env = m.env
	cmd.Stdin = strings.NewReader(stdin)
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	err := cmd.Run()
	code := 0
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		code = ee.ExitCode()
	} else if err != nil {
		m.t.Fatal(err)
	}
	return out.String(), errb.String(), code
}

func (m *machine) ok(stdin string, args ...string) string {
	m.t.Helper()
	out, errs, code := m.run(stdin, args...)
	if code != 0 {
		m.t.Fatalf("sec %s: exit %d\n%s", strings.Join(args, " "), code, errs)
	}
	return out
}

func (m *machine) code(want int, stdin string, args ...string) string {
	m.t.Helper()
	_, errs, code := m.run(stdin, args...)
	if code != want {
		m.t.Fatalf("sec %s: exit %d, want %d\n%s", strings.Join(args, " "), code, want, errs)
	}
	return errs
}

const pass = "correct horse battery staple\n"

func TestEndToEnd(t *testing.T) {
	a := newMachine(t)
	a.ok(pass, "init", "--stdin")
	a.ok("sk-test-aaaaaaaaaaaaaaaa", "add", "OPENAI_API_KEY", "--note", "test")
	a.ok("xoxb-1", "add", "SLACK_TOKEN")
	if got := a.ok("", "get", "OPENAI_API_KEY"); got != "sk-test-aaaaaaaaaaaaaaaa" {
		t.Fatalf("get: %q", got)
	}
	if got := a.ok("", "run", "OPENAI_API_KEY", "T=SLACK_TOKEN", "--", "sh", "-c", `printf %s "$T"`); got != "xoxb-1" {
		t.Fatalf("run: %q", got)
	}
	// A variable already in the environment is replaced, not shadowed.
	a.env = append(a.env, "T=stale")
	if got := a.ok("", "run", "T=SLACK_TOKEN", "--", "sh", "-c", `printf %s "$T"`); got != "xoxb-1" {
		t.Fatalf("run kept the old value: %q", got)
	}
	if got := a.ok("", "env", "SLACK_TOKEN"); got != "export SLACK_TOKEN=xoxb-1\n" {
		t.Fatalf("env: %q", got)
	}
	a.code(1, "", "get", "NOPE")
	if ls := a.ok("", "ls"); !strings.Contains(ls, "OPENAI_API_KEY") || strings.Contains(ls, "sk-test") {
		t.Fatalf("ls: %q", ls)
	}

	// A second machine copies the store, then both change the same secret.
	b := newMachine(t)
	b.ok(pass, "init", "--from", a.store(), "--stdin")
	a.ok("sk-from-a", "add", "OPENAI_API_KEY", "--replace")
	b.ok("sk-from-b", "add", "OPENAI_API_KEY", "--replace")
	b.ok("hf", "add", "HF_TOKEN")
	_, report, _ := a.run("", "sync", b.store())
	if !strings.Contains(report, "added: HF_TOKEN") || !strings.Contains(report, "changed on both machines: OPENAI_API_KEY") {
		t.Fatalf("sync report:\n%s", report)
	}
	if conflicts := a.ok("", "conflicts"); !strings.Contains(conflicts, "OPENAI_API_KEY") {
		t.Fatalf("conflicts: %q", conflicts)
	}
	a.ok("", "resolve", "OPENAI_API_KEY", "--keep", "newest")
	a.ok("", "sync")
	if got := b.ok("", "get", "OPENAI_API_KEY"); got != "sk-from-b" {
		t.Fatalf("after resolving: %q", got)
	}
	if out := b.ok("", "conflicts"); out != "" {
		t.Fatalf("conflict left on b: %q", out)
	}

	// Locking, and unlocking after a daemon restart.
	a.ok("", "daemon", "--stop")
	if errs := a.code(3, "", "get", "SLACK_TOKEN"); !strings.Contains(errs, "locked") {
		t.Fatalf("locked message: %q", errs)
	}
	a.code(1, "wrong\n", "unlock", "--stdin")
	a.ok(pass, "unlock", "--stdin")
	a.ok("", "get", "SLACK_TOKEN")

	// The log records who asked, and its chain verifies.
	log := a.ok("", "log", "--json", "--all")
	if !strings.Contains(log, `"op": "run"`) || strings.Contains(log, "sk-test") || strings.Contains(log, "xoxb-1") {
		t.Fatalf("log: %s", log)
	}
	a.ok("", "log", "--verify")
}

func TestDaemonResistsSameUserInspection(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("checks /proc")
	}
	a := newMachine(t)
	a.ok(pass, "init", "--stdin")
	out := a.ok("", "status", "--json")
	i := strings.Index(out, `"pid": `)
	if i < 0 {
		t.Fatalf("status: %s", out)
	}
	pid, _ := strconv.Atoi(strings.TrimRight(strings.Fields(out[i+7:])[0], ","))
	for _, f := range []string{"environ", "mem", "cmdline"} {
		_, err := os.ReadFile(filepath.Join("/proc", strconv.Itoa(pid), f))
		if f == "cmdline" {
			continue // readable by design
		}
		if err == nil {
			t.Fatalf("/proc/%d/%s is readable by another process of the same user", pid, f)
		}
	}
}

func TestImportLegacyFile(t *testing.T) {
	a := newMachine(t)
	a.ok(pass, "init", "--stdin")
	file := filepath.Join(a.root, "legacy.env")
	os.WriteFile(file, []byte("# ===== openai =====\n\n# ACTIVE (200)\nOPENAI_API_KEY=sk-1\n# INACTIVE (401)\n# OPENAI_OLD='sk-0'\n"), 0o600)
	_, errs, _ := a.run("", "import", file)
	if !strings.Contains(errs, "2 added") {
		t.Fatalf("import: %s", errs)
	}
	a.code(2, "", "get", "OPENAI_OLD")
	if got := a.ok("", "get", "OPENAI_API_KEY"); got != "sk-1" {
		t.Fatalf("got %q", got)
	}
	_, errs, _ = a.run("", "import", file)
	if !strings.Contains(errs, "0 added, 0 updated, 2 unchanged") {
		t.Fatalf("second import: %s", errs)
	}
}

// sec daemon --stop returns only once the daemon has exited. A daemon that
// still held its locks made the next command's autostart fail.
func TestStopWaitsForTheDaemonToExit(t *testing.T) {
	a := newMachine(t)
	a.ok(pass, "init", "--stdin")
	for round := 0; round < 5; round++ {
		a.ok("", "daemon", "--stop")
		for _, lock := range []string{filepath.Join(a.root, "state", "daemon.lock"), filepath.Join(a.root, "s.sock.lock")} {
			f, err := os.OpenFile(lock, os.O_RDWR, 0)
			if err != nil {
				t.Fatal(err)
			}
			err = unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB)
			f.Close()
			if err != nil {
				t.Fatalf("round %d: %s still held after daemon --stop", round, filepath.Base(lock))
			}
		}
		a.ok(pass, "unlock", "--stdin")
	}
}

func TestForgedRemovalInBackupDoesNotLockOut(t *testing.T) {
	a := newMachine(t)
	a.ok(pass, "init", "--stdin")
	a.ok("v", "add", "KEY")
	backup := filepath.Join(a.root, "backup")
	a.ok("", "sync", backup, "--init")
	// Someone with write access to the backup folder drops a removal marker.
	os.WriteFile(filepath.Join(backup, "unlock", "passphrase.revoked"), nil, 0o600)
	a.ok("", "sync", backup)
	if _, err := os.Stat(filepath.Join(a.store(), "unlock", "passphrase.age")); err != nil {
		t.Fatal("sync deleted the unlock file")
	}
	a.ok("", "daemon", "--stop")
	a.ok(pass, "unlock", "--stdin")
	a.ok("", "get", "KEY")
}

func TestCommentedOutIsNeverServed(t *testing.T) {
	a := newMachine(t)
	a.ok(pass, "init", "--stdin")
	file := filepath.Join(a.root, "group.env")
	os.WriteFile(file, []byte("# ACTIVE (200)\nOPENAI_API_KEY=sk-new\n# OPENAI_API_KEY_OLD=sk-old\n"), 0o600)
	a.ok("", "import", file)
	a.code(2, "", "get", "OPENAI_API_KEY_OLD")
}

func TestInitImportsTheNamedFile(t *testing.T) {
	a := newMachine(t)
	// A .env file where a default location would be; sec must not read it.
	a.env = append(a.env, "HOME="+a.root)
	os.MkdirAll(filepath.Join(a.root, ".secrets"), 0o700)
	os.WriteFile(filepath.Join(a.root, ".secrets", ".env"), []byte("HOME_KEY=h\n"), 0o600)
	file := filepath.Join(a.root, "app.env")
	os.WriteFile(file, []byte("OPENAI_API_KEY=sk-1\n"), 0o600)
	a.ok(pass, "init", "--stdin", "--import", file)
	if got := a.ok("", "get", "OPENAI_API_KEY"); got != "sk-1" {
		t.Fatalf("got %q", got)
	}
	a.code(1, "", "get", "HOME_KEY")
	if errs := a.code(1, "", "import"); !strings.Contains(errs, "usage: sec import FILE") {
		t.Fatalf("import without a file: %s", errs)
	}
}

func TestSyncToUnwritableDirFailsFast(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("root writes anywhere")
	}
	a := newMachine(t)
	a.ok(pass, "init", "--stdin")
	dir := filepath.Join(a.root, "ro")
	a.ok("", "sync", dir, "--init")
	a.ok("v", "add", "NEW")
	os.Chmod(dir, 0o555)
	defer os.Chmod(dir, 0o755)
	done := make(chan int, 1)
	go func() { _, _, code := a.run("", "sync", dir); done <- code }()
	select {
	case code := <-done:
		if code == 0 {
			t.Fatal("sync into an unwritable directory reported success")
		}
	case <-time.After(20 * time.Second):
		t.Fatal("sync hung")
	}
}

func TestDryRunAndOversizedInput(t *testing.T) {
	a := newMachine(t)
	a.ok(pass, "init", "--stdin")
	dir := filepath.Join(a.root, "other")
	a.ok("", "sync", dir, "--init")
	a.ok("v", "add", "MINE")
	if _, errs, _ := a.run("", "sync", "-n", dir); !strings.Contains(errs, "would be added: MINE") {
		t.Fatalf("dry run: %s", errs)
	}
	big := strings.Repeat("x", 1<<20+10)
	if errs := a.code(1, big, "add", "BIG"); !strings.Contains(errs, "larger than") {
		t.Fatalf("oversized value: %s", errs)
	}
}

func TestRekeyAndSwitchOtherMachine(t *testing.T) {
	a := newMachine(t)
	a.ok(pass, "init", "--stdin")
	a.ok("v1", "add", "KEY")
	b := newMachine(t)
	b.ok(pass, "init", "--from", a.store(), "--stdin")
	data, _ := os.ReadFile(filepath.Join(a.store(), "unlock", "passphrase.age"))
	a.ok(pass+"a brand new passphrase\n", "rekey", "--stdin")
	if got := a.ok("", "get", "KEY"); got != "v1" {
		t.Fatalf("after rekey: %q", got)
	}
	a.ok("v2", "add", "AFTER")
	// b still has the old store and cannot sync with the rekeyed one.
	if _, errs, code := b.run("", "sync", a.store()); code == 0 || !strings.Contains(errs, "--replace") {
		t.Fatalf("sync with a rekeyed store: %d %s", code, errs)
	}
	b.ok("a brand new passphrase\n", "init", "--from", a.store(), "--replace", "--stdin")
	if got := b.ok("", "get", "AFTER"); got != "v2" {
		t.Fatalf("b after switching: %q", got)
	}
	// Someone holding the old unlock file and passphrase recovers the old
	// store key, which opens nothing written after the rekey.
	oldDir := mustGlob(t, filepath.Join(filepath.Dir(a.store()), ".store.before-rekey-*"))[0]
	oldStore, err := store.Open(oldDir)
	if err != nil {
		t.Fatal(err)
	}
	sid, _ := age.NewScryptIdentity(strings.TrimSpace(pass))
	oldIdentity, err := store.UnwrapIdentity(data, sid)
	if err != nil {
		t.Fatal(err)
	}
	oldKeys, err := store.NewKeys(oldStore.Meta, oldIdentity)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range mustGlob(t, filepath.Join(a.store(), "keys", "AFTER", "*.sec")) {
		raw, _ := os.ReadFile(f)
		if _, _, err := oldKeys.Open(raw); err == nil {
			t.Fatal("the old key opens a secret added after the rekey")
		}
	}
}

func mustGlob(t *testing.T, p string) []string {
	m, err := filepath.Glob(p)
	if err != nil || len(m) == 0 {
		t.Fatalf("glob %s: %v", p, err)
	}
	return m
}

func TestRefusesUnhardenedDaemon(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("checks /proc")
	}
	a := newMachine(t)
	a.ok(pass, "init", "--stdin")
	a.ok("", "daemon", "--stop")
	// Something else listens on the socket, waiting for the store key.
	sock := filepath.Join(a.root, "s.sock")
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	got := make(chan string, 1)
	go func() {
		c, err := l.Accept()
		if err != nil {
			return
		}
		b := make([]byte, 4096)
		n, _ := c.Read(b)
		got <- string(b[:n])
		c.Close()
	}()
	if _, errs, code := a.run(pass, "unlock", "--stdin"); code == 0 || !strings.Contains(errs, "not a hardened sec daemon") {
		t.Fatalf("talked to an impostor: %d %s", code, errs)
	}
	select {
	case req := <-got:
		if strings.Contains(req, "AGE-SECRET-KEY") {
			t.Fatal("the store key went to an impostor")
		}
	case <-time.After(time.Second):
	}
}

func TestSyncConflictsExitAndTakeLater(t *testing.T) {
	a := newMachine(t)
	a.ok(pass, "init", "--stdin")
	a.ok("base", "add", "X")
	dir := filepath.Join(a.root, "shared")
	a.ok("", "sync", dir, "--init")
	b := newMachine(t)
	b.ok(pass, "init", "--from", dir, "--stdin")
	a.ok("from-a", "add", "X", "--replace")
	b.ok("from-b", "add", "X", "--replace")
	b.ok("", "sync", dir)
	a.ok("", "sync", dir, "--take", "remote")
	if got := a.ok("", "get", "X"); got != "from-b" {
		t.Fatalf("after --take remote: %q", got)
	}
	// Without --take, a sync that leaves a conflict exits 4.
	b.ok("", "sync", dir) // b gets the resolution first
	a.ok("from-a-again", "add", "X", "--replace")
	b.ok("from-b-again", "add", "X", "--replace")
	b.ok("", "sync", dir)
	a.code(4, "", "sync", dir)
}

func TestRewrittenSecJSONInSyncedCopy(t *testing.T) {
	a := newMachine(t)
	a.ok(pass, "init", "--stdin")
	a.ok("real-value", "add", "DATABASE_URL")
	// Someone who can write to the store folder points sec.json elsewhere.
	path := filepath.Join(a.store(), "sec.json")
	raw, _ := os.ReadFile(path)
	os.WriteFile(path, []byte(strings.Replace(string(raw), `"recipient": "age1`, `"recipient": "age1x`, 1)), 0o600)
	if got := a.ok("", "get", "DATABASE_URL"); got != "real-value" {
		t.Fatalf("got %q", got)
	}
	if status := a.ok("", "status"); !strings.Contains(status, "using this machine's record") {
		t.Fatalf("status does not report the rewritten sec.json:\n%s", status)
	}
}
