package audit

import (
	"database/sql"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func open(t *testing.T) (*Log, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "audit.db")
	l, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	return l, path
}

func TestAppendQueryVerify(t *testing.T) {
	l, _ := open(t)
	_, err := l.Append([]Event{
		{Host: "h", Request: "r1", Op: "run", Key: "SLACK_TOKEN", Outcome: OK, Agent: "claude-code", Session: "abc-1", PeerPID: 1, PeerUID: 1000},
		{Host: "h", Request: "r1", Op: "run", Key: "SLACK_WEBHOOK_URL", Outcome: OK, Agent: "claude-code", Session: "abc-1", PeerPID: 1, PeerUID: 1000},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := l.Append([]Event{{Host: "h", Request: "r2", Op: "get", Key: "OPENAI_API_KEY", Outcome: Locked, PeerPID: 2, PeerUID: 1000}}); err != nil {
		t.Fatal(err)
	}
	evs, err := l.Query(Filter{Key: "slack"})
	if err != nil || len(evs) != 2 || evs[0].Key != "SLACK_TOKEN" {
		t.Fatalf("query: %v %+v", err, evs)
	}
	evs, _ = l.Query(Filter{Session: "abc"})
	if len(evs) != 2 {
		t.Fatalf("session query: %d", len(evs))
	}
	evs, _ = l.Query(Filter{Agent: "none"})
	if len(evs) != 1 || evs[0].Outcome != Locked {
		t.Fatalf("agent none: %+v", evs)
	}
	evs, _ = l.Query(Filter{Limit: 1})
	if len(evs) != 1 || evs[0].Seq != 3 {
		t.Fatalf("limit: %+v", evs)
	}
	used, _ := l.UsedKeys(time.Now().Add(-time.Hour))
	if len(used) != 2 || used["OPENAI_API_KEY"] != "" {
		t.Fatalf("used: %v", used)
	}
	n, head, err := l.Verify()
	if err != nil || n != 3 || len(head) != 64 {
		t.Fatalf("verify: %d %q %v", n, head, err)
	}
}

func TestAppendOnly(t *testing.T) {
	l, _ := open(t)
	l.Append([]Event{{Host: "h", Request: "r", Op: "get", Key: "A", Outcome: OK}})
	if _, err := l.db.Exec(`UPDATE events SET key = 'B'`); err == nil || !strings.Contains(err.Error(), "append-only") {
		t.Fatalf("update allowed: %v", err)
	}
	if _, err := l.db.Exec(`DELETE FROM events`); err == nil {
		t.Fatal("delete allowed")
	}
}

func TestVerifyDetectsTampering(t *testing.T) {
	l, path := open(t)
	for i := 0; i < 3; i++ {
		l.Append([]Event{{Host: "h", Request: "r", Op: "get", Key: "A", Outcome: OK}})
	}
	// A same-user attacker can drop the triggers and edit rows directly.
	db, err := sql.Open("sqlite", "file:"+path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	db.Exec(`DROP TRIGGER events_no_update`)
	if _, err := db.Exec(`UPDATE events SET key = 'B' WHERE seq = 2`); err != nil {
		t.Fatal(err)
	}
	if _, _, err := l.Verify(); err == nil || !strings.Contains(err.Error(), "row 2") {
		t.Fatalf("edit not detected: %v", err)
	}
	db.Exec(`DROP TRIGGER events_no_delete`)
	db.Exec(`UPDATE events SET key = 'A' WHERE seq = 2`)
	if _, err := db.Exec(`DELETE FROM events WHERE seq = 2`); err != nil {
		t.Fatal(err)
	}
	if _, _, err := l.Verify(); err == nil || !strings.Contains(err.Error(), "missing") {
		t.Fatalf("deletion not detected: %v", err)
	}
}
