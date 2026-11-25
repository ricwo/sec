// Package proto defines the messages between the sec command and its daemon:
// one JSON request and one JSON response per connection on a Unix socket.
package proto

import "strings"

// Request is sent by the client.
type Request struct {
	Op string `json:"op"`
	// Store is the store directory the client expects the daemon to serve.
	Store string `json:"store"`

	Specs   []string `json:"specs,omitempty"` // NAME or TARGET=NAME, for get, run and env
	Pattern string   `json:"pattern,omitempty"`
	Long    bool     `json:"long,omitempty"`

	Name    string  `json:"name,omitempty"`
	Value   *string `json:"value,omitempty"`
	Status  *string `json:"status,omitempty"`
	Note    *string `json:"note,omitempty"`
	Section *string `json:"section,omitempty"`
	Replace bool    `json:"replace,omitempty"`
	DryRun  bool    `json:"dry_run,omitempty"`

	Keep  string `json:"keep,omitempty"` // resolve: version id prefix, or "newest"
	Split bool   `json:"split,omitempty"`

	Identity string `json:"identity,omitempty"` // unlock
	Method   string `json:"method,omitempty"`   // the unlock method that produced Identity
	// Redact lists strings the daemon keeps out of the log while unlocked,
	// such as the passphrase that unlocked it.
	Redact []string `json:"redact,omitempty"`
	TTL    string   `json:"ttl,omitempty"`
	// Heads are the conflicting versions the user was shown; resolve refuses
	// if they changed since.
	Heads []string `json:"heads,omitempty"`

	// IfVersion makes an edit conditional: it is refused (Response.Changed) if
	// this is no longer the secret's current version.
	IfVersion string `json:"if_version,omitempty"`

	Reason  string        `json:"reason,omitempty"`
	Entries []ImportEntry `json:"entries,omitempty"`
	// Cwd is the client's working directory as it reports it. The daemon prefers
	// what it reads from the OS and uses this where the OS cannot tell it.
	Cwd string `json:"cwd,omitempty"`
}

// Ops.
const (
	OpStatus    = "status"
	OpUnlock    = "unlock"
	OpLock      = "lock"
	OpList      = "ls"
	OpGet       = "get"
	OpRun       = "run"
	OpEnv       = "env"
	OpAdd       = "add"
	OpEdit      = "edit"
	OpRemove    = "rm"
	OpHistory   = "history"
	OpConflicts = "conflicts"
	OpResolve   = "resolve"
	OpImport    = "import"
	OpMatch     = "match"
	OpShutdown  = "shutdown"
)

// Exit codes the client uses for errors.
const (
	CodeError    = 1
	CodeRefused  = 2 // the secret exists but may not be served (INACTIVE)
	CodeLocked   = 3
	CodeNotFound = 1 // same as CodeError; scripts rely on it
)

// Response is sent by the daemon.
type Response struct {
	OK       bool     `json:"ok"`
	Error    string   `json:"error,omitempty"`
	Code     int      `json:"code,omitempty"`
	Warnings []string `json:"warnings,omitempty"`

	Values    []KV          `json:"values,omitempty"`
	List      []Item        `json:"list,omitempty"`
	Status    *Status       `json:"status,omitempty"`
	History   []VersionInfo `json:"history,omitempty"`
	Conflicts []Conflict    `json:"conflicts,omitempty"`
	Import    *ImportResult `json:"import,omitempty"`
	Matches   []Match       `json:"matches,omitempty"`
	Version   string        `json:"version,omitempty"`
	Message   string        `json:"message,omitempty"`
	// Changed is set when a request was refused because of IfVersion.
	Changed bool `json:"changed,omitempty"`
}

// KV is one value handed out, under the name the caller asked for.
type KV struct {
	Target string `json:"target"`
	Name   string `json:"name"`
	Value  string `json:"value"`
}

// Item is one secret in a listing. Values are never listed.
type Item struct {
	Name     string `json:"name"`
	Status   string `json:"status,omitempty"`
	Section  string `json:"section,omitempty"`
	Note     string `json:"note,omitempty"`
	Conflict bool   `json:"conflict,omitempty"`
	Updated  string `json:"updated,omitempty"`
	Host     string `json:"host,omitempty"`
	By       string `json:"by,omitempty"`
	Version  string `json:"version,omitempty"` // id of the current version
}

// VersionInfo describes one version without its value. ValueFP is a short keyed
// fingerprint: equal fingerprints mean equal values.
type VersionInfo struct {
	ID      string   `json:"id"`
	Time    string   `json:"time"`
	Host    string   `json:"host"`
	By      string   `json:"by,omitempty"`
	Op      string   `json:"op"`
	Status  string   `json:"status,omitempty"`
	Note    string   `json:"note,omitempty"`
	Section string   `json:"section,omitempty"`
	ValueFP string   `json:"value_fp,omitempty"`
	Length  int      `json:"length,omitempty"`
	Parents []string `json:"parents,omitempty"`
	Head    bool     `json:"head,omitempty"`
}

// Conflict is a secret whose heads disagree.
type Conflict struct {
	Name  string        `json:"name"`
	Heads []VersionInfo `json:"heads"`
}

// Match is a logged request that handed out or stored a value.
type Match struct {
	Seq     int64  `json:"seq"`
	Time    string `json:"time"`
	Op      string `json:"op"`
	Key     string `json:"key"`
	Agent   string `json:"agent,omitempty"`
	Session string `json:"session,omitempty"`
	Cwd     string `json:"cwd,omitempty"`
}

// Status describes the daemon.
type Status struct {
	Locked     bool     `json:"locked"`
	Store      string   `json:"store"`
	StoreID    string   `json:"store_id"`
	Recipient  string   `json:"recipient"`
	Secrets    int      `json:"secrets"`
	Conflicts  []string `json:"conflicts,omitempty"`
	Problems   []string `json:"problems,omitempty"`
	PID        int      `json:"pid"`
	Version    string   `json:"version"`
	Host       string   `json:"host"`
	UnlockedAt string   `json:"unlocked_at,omitempty"`
	ExpiresAt  string   `json:"expires_at,omitempty"`
	Audit      string   `json:"audit"`
	Hardened   bool     `json:"hardened"`
}

// ImportEntry is one secret to import.
type ImportEntry struct {
	Name    string `json:"name"`
	Value   string `json:"value"`
	Status  string `json:"status,omitempty"`
	Note    string `json:"note,omitempty"`
	Section string `json:"section,omitempty"`
}

// ImportResult says what an import did with each name.
type ImportResult struct {
	Added   []string `json:"added,omitempty"`
	Updated []string `json:"updated,omitempty"`
	Same    []string `json:"same,omitempty"`
	Differs []string `json:"differs,omitempty"`
}

// Statuses whose values are kept for the record but never handed out.
var refused = map[string]bool{"INACTIVE": true, "REVOKED": true, "EXPIRED": true}

// Refused reports whether a status forbids handing the value out. Statuses
// are free text ("INACTIVE (401)", "revoked: leaked"); the first word decides.
func Refused(status string) bool {
	f := strings.FieldsFunc(strings.ToUpper(status), func(r rune) bool {
		return !(r >= 'A' && r <= 'Z')
	})
	return len(f) > 0 && refused[f[0]]
}
