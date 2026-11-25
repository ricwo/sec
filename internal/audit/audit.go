// Package audit is sec's access log: one SQLite database per machine, written
// only by the daemon, recording every request and who made it.
//
// Rows form a hash chain (each row's hash covers the previous row's hash), and
// triggers refuse UPDATE and DELETE. Both catch accidents and careless edits.
// Neither stops a process running as the same user, which can drop the triggers
// and rewrite the chain; for that the chain head has to be kept somewhere that
// process cannot reach.
package audit

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/ricwo/sec/internal/ids"
	_ "modernc.org/sqlite"
)

// Event is one row. Fields are grouped by how far they can be trusted: the
// daemon's own facts, what the kernel says about the caller (peer pid and uid),
// what the daemon read about the caller's process, and what the caller claims
// through its environment.
type Event struct {
	Seq     int64  `json:"seq"`
	ID      string `json:"id"`
	Time    string `json:"time"`
	Host    string `json:"host"`
	Request string `json:"request"`
	Op      string `json:"op"`
	Key     string `json:"key,omitempty"`
	Version string `json:"version,omitempty"`
	Outcome string `json:"outcome"`
	Detail  string `json:"detail,omitempty"`
	Reason  string `json:"reason,omitempty"`
	ValueFP string `json:"value_fp,omitempty"`

	PeerPID   int    `json:"peer_pid"`
	PeerUID   int    `json:"peer_uid"`
	PeerStart uint64 `json:"peer_start,omitempty"`

	Exe      string `json:"exe,omitempty"`
	Cwd      string `json:"cwd,omitempty"`
	Argv     string `json:"argv,omitempty"`
	Parent   string `json:"parent,omitempty"`
	Ancestry string `json:"ancestry,omitempty"`
	Repo     string `json:"repo,omitempty"`
	Branch   string `json:"branch,omitempty"`

	Agent        string `json:"agent,omitempty"`
	AgentVersion string `json:"agent_version,omitempty"`
	Session      string `json:"session,omitempty"`
	AgentPID     int    `json:"agent_pid,omitempty"`
	Verified     bool   `json:"verified,omitempty"`
	Pane         string `json:"pane,omitempty"`
	Env          string `json:"env,omitempty"`

	Prev string `json:"prev"`
	Hash string `json:"hash"`
}

// Outcomes.
const (
	OK       = "ok"
	Denied   = "denied"
	NotFound = "not_found"
	Locked   = "locked"
	Failed   = "error"
)

const schema = `
CREATE TABLE IF NOT EXISTS events (
	seq           INTEGER PRIMARY KEY,
	id            TEXT NOT NULL UNIQUE,
	time          TEXT NOT NULL,
	host          TEXT NOT NULL,
	request       TEXT NOT NULL,
	op            TEXT NOT NULL,
	key           TEXT NOT NULL DEFAULT '',
	version       TEXT NOT NULL DEFAULT '',
	outcome       TEXT NOT NULL,
	detail        TEXT NOT NULL DEFAULT '',
	reason        TEXT NOT NULL DEFAULT '',
	value_fp      TEXT NOT NULL DEFAULT '',
	peer_pid      INTEGER NOT NULL,
	peer_uid      INTEGER NOT NULL,
	peer_start    INTEGER NOT NULL DEFAULT 0,
	exe           TEXT NOT NULL DEFAULT '',
	cwd           TEXT NOT NULL DEFAULT '',
	argv          TEXT NOT NULL DEFAULT '',
	parent        TEXT NOT NULL DEFAULT '',
	ancestry      TEXT NOT NULL DEFAULT '',
	repo          TEXT NOT NULL DEFAULT '',
	branch        TEXT NOT NULL DEFAULT '',
	agent         TEXT NOT NULL DEFAULT '',
	agent_version TEXT NOT NULL DEFAULT '',
	session       TEXT NOT NULL DEFAULT '',
	agent_pid     INTEGER NOT NULL DEFAULT 0,
	verified      INTEGER NOT NULL DEFAULT 0,
	pane          TEXT NOT NULL DEFAULT '',
	env           TEXT NOT NULL DEFAULT '',
	prev          TEXT NOT NULL,
	hash          TEXT NOT NULL
) STRICT;
CREATE INDEX IF NOT EXISTS events_key ON events(key, time);
CREATE INDEX IF NOT EXISTS events_session ON events(session, time);
CREATE INDEX IF NOT EXISTS events_time ON events(time);
CREATE INDEX IF NOT EXISTS events_value ON events(value_fp) WHERE value_fp != '';
CREATE TRIGGER IF NOT EXISTS events_no_update BEFORE UPDATE ON events
	BEGIN SELECT RAISE(ABORT, 'the audit log is append-only'); END;
CREATE TRIGGER IF NOT EXISTS events_no_delete BEFORE DELETE ON events
	BEGIN SELECT RAISE(ABORT, 'the audit log is append-only'); END;
CREATE TRIGGER IF NOT EXISTS events_no_replace BEFORE INSERT ON events
	WHEN EXISTS (SELECT 1 FROM events WHERE seq = NEW.seq OR id = NEW.id)
	BEGIN SELECT RAISE(ABORT, 'the audit log is append-only'); END;
`

const columns = `seq, id, time, host, request, op, key, version, outcome, detail, reason, value_fp,
	peer_pid, peer_uid, peer_start, exe, cwd, argv, parent, ancestry, repo, branch,
	agent, agent_version, session, agent_pid, verified, pane, env, prev, hash`

// Log is an open audit database.
type Log struct {
	db *sql.DB
	mu sync.Mutex
}

// Open opens or creates the database at path.
func Open(path string) (*Log, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	// Create the file ourselves so it is private from the start.
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return nil, err
	}
	f.Close()
	dsn := "file:" + path + "?_pragma=journal_mode(WAL)&_pragma=synchronous(FULL)&_pragma=busy_timeout(5000)&_pragma=recursive_triggers(1)"
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	var v string
	if err := db.QueryRow(`SELECT sqlite_version()`).Scan(&v); err != nil {
		db.Close()
		return nil, fmt.Errorf("opening audit log %s: %w", path, err)
	}
	if _, err := db.Exec(schema); err != nil {
		db.Close()
		return nil, fmt.Errorf("audit log schema: %w", err)
	}
	return &Log{db: db}, nil
}

// Close closes the database.
func (l *Log) Close() error { return l.db.Close() }

func hashEvent(e Event) string {
	e.Hash = ""
	b, err := json.Marshal(e)
	if err != nil {
		panic(err)
	}
	h := sha256.New()
	h.Write([]byte("sec audit v1\n"))
	h.Write(b)
	return hex.EncodeToString(h.Sum(nil))
}

// Append writes events in one transaction, chaining each to the one before. It
// fills in Seq, ID, Time (if empty), Prev and Hash.
func (l *Log) Append(events []Event) ([]Event, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	tx, err := l.db.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	var seq int64
	var prev string
	err = tx.QueryRow(`SELECT seq, hash FROM events ORDER BY seq DESC LIMIT 1`).Scan(&seq, &prev)
	if errors.Is(err, sql.ErrNoRows) {
		seq, prev, err = 0, strings.Repeat("0", 64), nil
	}
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC().Format(time.RFC3339Nano)
	out := make([]Event, len(events))
	for i, e := range events {
		normalize(&e)
		seq++
		e.Seq, e.Prev = seq, prev
		if e.ID == "" {
			e.ID = ids.New()
		}
		if e.Time == "" {
			e.Time = now
		}
		e.Hash = hashEvent(e)
		prev = e.Hash
		if _, err := tx.Exec(`INSERT INTO events (`+columns+`) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
			e.Seq, e.ID, e.Time, e.Host, e.Request, e.Op, e.Key, e.Version, e.Outcome, e.Detail, e.Reason, e.ValueFP,
			e.PeerPID, e.PeerUID, int64(e.PeerStart), e.Exe, e.Cwd, e.Argv, e.Parent, e.Ancestry, e.Repo, e.Branch,
			e.Agent, e.AgentVersion, e.Session, e.AgentPID, e.Verified, e.Pane, e.Env, e.Prev, e.Hash); err != nil {
			return nil, err
		}
		out[i] = e
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return out, nil
}

// normalize replaces invalid UTF-8 in every text field. The hash is computed
// over a JSON encoding, which would otherwise map different invalid bytes to
// the same text and let them be swapped undetected.
func normalize(e *Event) {
	for _, p := range []*string{&e.ID, &e.Time, &e.Host, &e.Request, &e.Op, &e.Key, &e.Version, &e.Outcome, &e.Detail, &e.Reason, &e.ValueFP,
		&e.Exe, &e.Cwd, &e.Argv, &e.Parent, &e.Ancestry, &e.Repo, &e.Branch, &e.Agent, &e.AgentVersion, &e.Session, &e.Pane, &e.Env} {
		*p = strings.ToValidUTF8(*p, "\uFFFD")
	}
}

func scanEvent(rows *sql.Rows) (Event, error) {
	var e Event
	var start int64
	err := rows.Scan(&e.Seq, &e.ID, &e.Time, &e.Host, &e.Request, &e.Op, &e.Key, &e.Version, &e.Outcome, &e.Detail, &e.Reason, &e.ValueFP,
		&e.PeerPID, &e.PeerUID, &start, &e.Exe, &e.Cwd, &e.Argv, &e.Parent, &e.Ancestry, &e.Repo, &e.Branch,
		&e.Agent, &e.AgentVersion, &e.Session, &e.AgentPID, &e.Verified, &e.Pane, &e.Env, &e.Prev, &e.Hash)
	e.PeerStart = uint64(start)
	return e, err
}

// Filter selects events. Empty fields match everything.
type Filter struct {
	Key      string // substring of the key name, case-insensitive
	KeyExact bool   // Key is a whole name
	Agent    string // agent name, or "none" for requests without an agent
	Session  string // prefix of the session id
	Op       string
	NotOps   []string // leave these out
	Outcome  string
	ValueFP  string
	Since    time.Time
	Seq      int64 // one row
	Limit    int   // newest N; 0 for all
}

// Query returns matching events, oldest first.
func (l *Log) Query(f Filter) ([]Event, error) {
	var where []string
	var args []any
	switch {
	case f.Key == "":
	case f.KeyExact:
		where = append(where, `key = ?`)
		args = append(args, f.Key)
	default:
		where = append(where, `key LIKE ? ESCAPE '\'`)
		args = append(args, "%"+likeEscape(f.Key)+"%")
	}
	switch f.Agent {
	case "":
	case "none":
		where = append(where, `agent = ''`)
	default:
		where = append(where, `agent = ?`)
		args = append(args, f.Agent)
	}
	if f.Session != "" {
		where = append(where, `session LIKE ? ESCAPE '\'`)
		args = append(args, likeEscape(f.Session)+"%")
	}
	if f.Op != "" {
		where = append(where, `op = ?`)
		args = append(args, f.Op)
	}
	for _, op := range f.NotOps {
		where = append(where, `op != ?`)
		args = append(args, op)
	}
	if f.Outcome != "" {
		where = append(where, `outcome = ?`)
		args = append(args, f.Outcome)
	}
	if f.ValueFP != "" {
		where = append(where, `value_fp = ?`)
		args = append(args, f.ValueFP)
	}
	if f.Seq > 0 {
		where = append(where, `seq = ?`)
		args = append(args, f.Seq)
	}
	if !f.Since.IsZero() {
		where = append(where, `time >= ?`)
		args = append(args, f.Since.UTC().Format(time.RFC3339Nano))
	}
	q := `SELECT ` + columns + ` FROM events`
	if len(where) > 0 {
		q += ` WHERE ` + strings.Join(where, " AND ")
	}
	q += ` ORDER BY seq DESC`
	if f.Limit > 0 {
		q += fmt.Sprintf(` LIMIT %d`, f.Limit)
	}
	rows, err := l.db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Event
	for rows.Next() {
		e, err := scanEvent(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	for i, j := 0, len(out)-1; i < j; i, j = i+1, j-1 {
		out[i], out[j] = out[j], out[i]
	}
	return out, rows.Err()
}

// UsedKeys returns the keys whose values were handed out since a time, with the
// time of the last use.
func (l *Log) UsedKeys(since time.Time) (map[string]string, error) {
	rows, err := l.db.Query(`SELECT key, MAX(time) FROM events
		WHERE outcome = 'ok' AND op IN ('get','run','env') AND key != '' AND time >= ?
		GROUP BY key`, since.UTC().Format(time.RFC3339Nano))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]string{}
	for rows.Next() {
		var k, t string
		if err := rows.Scan(&k, &t); err != nil {
			return nil, err
		}
		out[k] = t
	}
	return out, rows.Err()
}

// Start returns the time of the first row, empty if there is none.
func (l *Log) Start() (string, error) {
	var t sql.NullString
	err := l.db.QueryRow(`SELECT MIN(time) FROM events`).Scan(&t)
	return t.String, err
}

// Agents returns the names of the agents in the log.
func (l *Log) Agents() ([]string, error) {
	rows, err := l.db.Query(`SELECT DISTINCT agent FROM events WHERE agent != '' ORDER BY agent`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var a string
		if err := rows.Scan(&a); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// Verify walks the chain and reports the first break, or the number of rows
// checked and the head hash.
func (l *Log) Verify() (rows int64, head string, err error) {
	rs, err := l.db.Query(`SELECT ` + columns + ` FROM events ORDER BY seq`)
	if err != nil {
		return 0, "", err
	}
	defer rs.Close()
	prev := strings.Repeat("0", 64)
	var want int64 = 1
	for rs.Next() {
		e, err := scanEvent(rs)
		if err != nil {
			return rows, "", err
		}
		if e.Seq != want {
			return rows, "", fmt.Errorf("rows %d to %d are missing", want, e.Seq-1)
		}
		if e.Prev != prev {
			return rows, "", fmt.Errorf("row %d does not follow row %d (the chain was cut or rewritten)", e.Seq, e.Seq-1)
		}
		if hashEvent(e) != e.Hash {
			return rows, "", fmt.Errorf("row %d was changed after it was written", e.Seq)
		}
		prev = e.Hash
		want++
		rows++
	}
	return rows, prev, rs.Err()
}

func likeEscape(s string) string {
	return strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(s)
}
