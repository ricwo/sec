// Package daemon serves secrets to the sec command over a Unix socket.
//
// The daemon holds the unlocked store key in memory, so commands (and the agents
// running them) never need a passphrase. It is the only writer of the audit log:
// every request is recorded with the caller's pid from the kernel, its parent
// processes and the agent it claims to be, before any value is handed out. If the
// log cannot be written, the request fails.
package daemon

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"

	"filippo.io/age"
	"golang.org/x/sys/unix"

	"github.com/ricwo/sec/internal/audit"
	"github.com/ricwo/sec/internal/paths"
	"github.com/ricwo/sec/internal/procinfo"
	"github.com/ricwo/sec/internal/proto"
	"github.com/ricwo/sec/internal/store"
)

// Server is a running daemon.
type Server struct {
	dirs     paths.Dirs
	st       *store.Store
	storeDir string // resolved, for comparing with clients
	log      *audit.Log
	host     string
	version  string
	hardened bool
	logger   *log.Logger

	mu     sync.Mutex
	keys   *store.Keys
	method string // the unlock method used; removal markers never prune it
	// redactExtra holds strings to keep out of the log while unlocked, such as
	// the passphrase that unlocked it (scripts may pass it on a command line).
	redactExtra []nameValue
	lastMatch   time.Time
	seen        *seenLog
	missing     map[string][]string
	unlockedAt  time.Time
	expires     time.Time
	cache       map[string]*store.Version
	entries     map[string]*store.Entry
	problems    []store.Problem
	stop        chan struct{}
}

// New prepares a server for the store in dirs.
func New(dirs paths.Dirs, version string, logger *log.Logger) (*Server, error) {
	st, warning, err := store.OpenPinned(dirs.Store, dirs.TrustFile())
	if err != nil {
		return nil, err
	}
	if warning != "" {
		logger.Print(warning)
	}
	lg, err := audit.Open(dirs.AuditDB())
	if err != nil {
		return nil, err
	}
	host, _ := os.Hostname()
	host, _, _ = strings.Cut(host, ".")
	return &Server{
		dirs: dirs, st: st, storeDir: resolve(dirs.Store), log: lg, host: host, version: version,
		logger: logger, cache: map[string]*store.Version{}, stop: make(chan struct{}),
		seen: loadSeen(dirs.SeenFile(st.Meta.ID)),
	}, nil
}

func resolve(p string) string {
	if r, err := filepath.EvalSymlinks(p); err == nil {
		return r
	}
	return filepath.Clean(p)
}

// ErrRunning means another daemon already serves this socket.
var ErrRunning = errors.New("a sec daemon is already running")

// Run starts the daemon and blocks until it is stopped.
func Run(dirs paths.Dirs, version string, logger *log.Logger) error {
	if err := os.MkdirAll(dirs.State, 0o700); err != nil {
		return err
	}
	lock, err := os.OpenFile(filepath.Join(dirs.State, "daemon.lock"), os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return err
	}
	defer lock.Close()
	if err := unix.Flock(int(lock.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		return ErrRunning
	}
	if err := os.MkdirAll(filepath.Dir(dirs.Sock), 0o700); err != nil {
		return err
	}
	// One daemon per socket too, whatever its state directory: a second one
	// must not take over the socket a running daemon serves.
	sockLock, err := os.OpenFile(dirs.Sock+".lock", os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return err
	}
	defer sockLock.Close()
	if err := unix.Flock(int(sockLock.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		return ErrRunning
	}
	if c, err := net.DialTimeout("unix", dirs.Sock, time.Second); err == nil {
		c.Close()
		return ErrRunning
	}
	s, err := New(dirs, version, logger)
	if err != nil {
		return err
	}
	defer s.log.Close()
	if err := procinfo.Harden(); err != nil {
		logger.Printf("warning: could not harden the daemon against same-user debugging: %v", err)
	} else {
		s.hardened = true
	}
	// A stale socket is removed; anything else at that path is left alone.
	if fi, err := os.Lstat(dirs.Sock); err == nil {
		if fi.Mode()&os.ModeSocket == 0 {
			return fmt.Errorf("%s exists and is not a socket; not touching it", dirs.Sock)
		}
		os.Remove(dirs.Sock)
	}
	l, err := net.ListenUnix("unix", &net.UnixAddr{Name: dirs.Sock, Net: "unix"})
	if err != nil {
		return err
	}
	l.SetUnlinkOnClose(false)
	if err := os.Chmod(dirs.Sock, 0o600); err != nil {
		l.Close()
		return err
	}
	mine, _ := os.Lstat(dirs.Sock)
	if err := s.autoUnlock(); err != nil {
		logger.Printf("identity file did not unlock the store: %v", err)
	}
	sigs := make(chan os.Signal, 1)
	signal.Notify(sigs, syscall.SIGTERM, syscall.SIGINT, syscall.SIGHUP)
	go func() {
		select {
		case <-sigs:
		case <-s.stop:
		}
		l.Close()
	}()
	go s.expireLoop()
	logger.Printf("sec daemon %s serving %s on %s (pid %d)", version, s.storeDir, dirs.Sock, os.Getpid())
	err = s.Serve(l)
	// Remove the socket only if it is still the one this daemon created.
	if now, statErr := os.Lstat(dirs.Sock); statErr == nil && mine != nil && os.SameFile(now, mine) {
		os.Remove(dirs.Sock)
	}
	return err
}

// maxConns bounds the connections served at once.
const maxConns = 32

// Serve accepts connections until l is closed. Running out of file
// descriptors or connection slots makes it wait, not exit.
func (s *Server) Serve(l net.Listener) error {
	slots := make(chan struct{}, maxConns)
	for {
		c, err := l.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return nil
			}
			s.logger.Printf("accept: %v", err)
			time.Sleep(100 * time.Millisecond)
			continue
		}
		select {
		case slots <- struct{}{}:
			go func() {
				defer func() { <-slots }()
				s.handleConn(c)
			}()
		default:
			json.NewEncoder(c).Encode(proto.Response{Error: "the sec daemon is busy; try again", Code: proto.CodeError})
			c.Close()
		}
	}
}

// maxRequest bounds one request.
const maxRequest = 4 << 20

func (s *Server) handleConn(c net.Conn) {
	defer c.Close()
	defer func() {
		// One bad request must not take the daemon (and the unlocked key that
		// every agent relies on) down with it.
		if r := recover(); r != nil {
			s.logger.Printf("request failed: %v", r)
			json.NewEncoder(c).Encode(proto.Response{Error: fmt.Sprintf("internal error: %v (see the daemon log)", r), Code: proto.CodeError})
		}
	}()
	c.SetDeadline(time.Now().Add(2 * time.Minute))
	uc, ok := c.(*net.UnixConn)
	if !ok {
		return
	}
	pid, uid, err := procinfo.Peer(uc)
	if err != nil {
		s.logger.Printf("peer credentials: %v", err)
		return
	}
	// The caller's start time right away, to notice if its pid is reused
	// (it exited and another process took the number) before inspection.
	started := procinfo.StartTime(pid)
	enc := json.NewEncoder(c)
	if uid != os.Getuid() {
		enc.Encode(proto.Response{Error: "permission denied", Code: proto.CodeError})
		return
	}
	var req proto.Request
	if err := json.NewDecoder(bufio.NewReader(io.LimitReader(c, maxRequest))).Decode(&req); err != nil {
		enc.Encode(proto.Response{Error: "bad request: " + err.Error(), Code: proto.CodeError})
		return
	}
	resp := s.Handle(&req, func() *caller { return inspectCaller(pid, uid, started, req.Cwd, req.Reason) })
	if err := enc.Encode(resp); err != nil {
		s.logger.Printf("writing response: %v", err)
		if len(resp.Values) > 0 {
			// The log already says these were handed out; say they were not.
			names := make([]string, len(resp.Values))
			for i, kv := range resp.Values {
				names[i] = kv.Name
			}
			s.log.Append([]audit.Event{{
				Host: s.host, Request: store.NewID(), Op: "undelivered", Outcome: audit.Failed,
				Detail: "the reply carrying " + strings.Join(names, ", ") + " could not be written", PeerPID: pid, PeerUID: uid,
			}})
		}
	}
}

// Handle answers one request. who is called at most once, when the request needs
// to know its caller.
func (s *Server) Handle(req *proto.Request, who func() *caller) *proto.Response {
	if req.Op != proto.OpShutdown && req.Store != "" && resolve(req.Store) != s.storeDir {
		return fail(proto.CodeError, "this daemon serves %s, not %s. Stop it with `sec daemon --stop`, or point SEC_SOCK elsewhere", s.storeDir, req.Store)
	}
	h, ok := handlers[req.Op]
	if !ok {
		return fail(proto.CodeError, "unknown request %q (is the daemon older than this sec? run `sec daemon --stop`)", req.Op)
	}
	// Inspecting the caller reads files it controls (its working directory's
	// .git), so it happens before taking the lock that serializes requests.
	var c *caller
	if h.needsCaller {
		c = who()
		if req.Reason != "" {
			c.reason = req.Reason
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.expires.IsZero() && now().After(s.expires) {
		s.lockLocked()
		s.logger.Printf("locked: unlock period ended")
	}
	if err := s.refresh(); err != nil {
		switch req.Op {
		case proto.OpStatus, proto.OpLock, proto.OpShutdown:
			s.problems = append(s.problems, store.Problem{Path: s.st.Dir, Err: err.Error()})
		default:
			return fail(proto.CodeError, "reading the store: %v", err)
		}
	}
	return h.fn(s, req, c)
}

// now is the wall-clock time. Unlock periods are measured on the wall clock,
// so a machine that sleeps through the end of one wakes up locked.
func now() time.Time { return time.Now().Round(0) }

// refresh picks up versions written since the last request, by this daemon or
// by anything else (sync, Syncthing), and decrypts them if unlocked.
func (s *Server) refresh() error {
	// Which store this machine trusts is recorded outside the store (the pin);
	// sec.json is only a hint. If the record now names another store (sec init
	// ran again), the key held is for the old one: lock.
	cur, warning, err := store.OpenPinned(s.st.Dir, s.dirs.TrustFile())
	if err != nil {
		s.lockLocked()
		return err
	}
	if cur.Meta.ID != s.st.Meta.ID || cur.Meta.Recipient != s.st.Meta.Recipient {
		s.logger.Printf("the store at %s is now %s (was %s); locking", s.st.Dir, cur.Meta.ID, s.st.Meta.ID)
		s.lockLocked()
		s.seen = loadSeen(s.dirs.SeenFile(cur.Meta.ID))
	}
	s.st = cur
	byName, problems, err := s.st.Scan(s.cache)
	if err != nil {
		return err
	}
	if warning != "" {
		problems = append(problems, store.Problem{Path: s.st.Dir, Err: warning})
	}
	// Forget cached files that are gone.
	live := map[string]bool{}
	for _, vs := range byName {
		for _, v := range vs {
			live[v.Path] = true
		}
	}
	for p := range s.cache {
		if !live[p] {
			delete(s.cache, p)
		}
	}
	s.missing = nil
	if s.keys != nil {
		// Only versions that verify count. Anything else (damage, or a file
		// planted by someone without the key) is listed as a problem and has
		// no effect on what is served.
		verified := map[string][]*store.Version{}
		present := map[string]bool{}
		var all []*store.Version
		for name, vs := range byName {
			for _, v := range vs {
				if v.Body == nil && v.Err == "" {
					if err := s.keys.Decrypt(v); err != nil {
						v.Err = err.Error()
					}
				}
				if v.Err != "" {
					problems = append(problems, store.Problem{Path: v.Path, Name: v.Name, ID: v.ID, Err: v.Err})
					continue
				}
				verified[name] = append(verified[name], v)
				present[v.ID] = true
				all = append(all, v)
			}
		}
		if err := s.seen.add(all); err != nil {
			problems = append(problems, store.Problem{Path: s.seen.path, Err: "recording seen versions: " + err.Error()})
		}
		s.missing = s.seen.missing(present)
		byName = verified
		pruned, err := s.st.PruneRevoked(s.keys, s.method)
		for _, l := range pruned {
			s.logger.Printf("removed unlock method %s (removed on another machine)", l)
		}
		if err != nil {
			problems = append(problems, store.Problem{Path: s.st.Dir, Err: "removing unlock methods: " + err.Error()})
		}
	}
	s.entries = store.BuildAll(byName)
	s.problems = problems
	return nil
}

// damaged explains why name cannot be trusted right now, or returns "": a
// version this machine verified before is missing or no longer verifies, so
// what is left may be older than the truth.
func (s *Server) damaged(name string) string {
	ids := s.missing[name]
	if len(ids) == 0 {
		return ""
	}
	sort.Strings(ids)
	id := ids[len(ids)-1]
	path := s.st.VersionPath(name, id)
	return fmt.Sprintf("version %s of %s, which this machine has seen before, is missing or no longer verifies (%s). Serving what is left could roll it back. `sec sync` with a machine that has a good copy restores it; if you restored an older copy of the store on purpose, delete %s", id[len(id)-8:], name, path, s.seen.path)
}

func (s *Server) unlock(identity, method string, ttl time.Duration) error {
	k, err := store.NewKeys(s.st.Meta, identity)
	if err != nil {
		return err
	}
	s.keys = k
	s.method = method
	s.unlockedAt = now()
	s.expires = time.Time{}
	if ttl > 0 {
		s.expires = s.unlockedAt.Add(ttl)
	}
	if err := s.refresh(); err != nil {
		s.lockLocked()
		return err
	}
	return nil
}

// expireLoop locks the store when an unlock with --ttl runs out, even if no
// request arrives to notice.
func (s *Server) expireLoop() {
	tick := time.NewTicker(15 * time.Second)
	defer tick.Stop()
	for {
		select {
		case <-s.stop:
			return
		case <-tick.C:
			s.mu.Lock()
			if !s.expires.IsZero() && now().After(s.expires) {
				s.lockLocked()
				s.logger.Printf("locked: unlock period ended")
			}
			s.mu.Unlock()
		}
	}
}

// lockLocked forgets the key and every decrypted value. s.mu must be held.
func (s *Server) lockLocked() {
	s.keys = nil
	s.method = ""
	s.redactExtra = nil
	s.unlockedAt, s.expires = time.Time{}, time.Time{}
	s.cache = map[string]*store.Version{}
	s.entries = nil
}

// autoUnlock unlocks with this machine's identity file, if it has one that needs
// no interaction (a plain age key, not a hardware plugin).
func (s *Server) autoUnlock() error {
	data, err := os.ReadFile(s.dirs.IdentityFile())
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	var ids []age.Identity
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "AGE-PLUGIN-") {
			continue
		}
		parsed, err := age.ParseIdentities(strings.NewReader(line))
		if err != nil {
			return fmt.Errorf("%s: %w", s.dirs.IdentityFile(), err)
		}
		ids = append(ids, parsed...)
	}
	if len(ids) == 0 {
		return nil
	}
	methods, err := s.st.UnlockMethods()
	if err != nil {
		return err
	}
	for _, m := range methods {
		if m.Path == "" || isScrypt(m.Types) {
			continue
		}
		raw, err := os.ReadFile(m.Path)
		if err != nil {
			continue
		}
		identity, err := store.UnwrapIdentity(raw, ids...)
		if err != nil {
			continue
		}
		if _, err := store.NewKeys(s.st.Meta, identity); err != nil {
			continue
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		if err := s.unlock(identity, m.Label, 0); err != nil {
			return err
		}
		if _, err := s.log.Append([]audit.Event{{
			Host: s.host, Request: store.NewID(), Op: proto.OpUnlock, Outcome: audit.OK,
			Detail: "at start, with the identity file (unlock method " + m.Label + ")", PeerPID: os.Getpid(), PeerUID: os.Getuid(),
		}}); err != nil {
			s.lockLocked()
			return fmt.Errorf("the audit log cannot be written, so sec stays locked: %w", err)
		}
		s.logger.Printf("unlocked with the identity file (%s)", m.Label)
		return nil
	}
	return errors.New("no unlock method matches it")
}

func isScrypt(types []string) bool {
	for _, t := range types {
		if t == "scrypt" {
			return true
		}
	}
	return false
}

// record writes audit rows for a request, filling in what is common to all and
// removing secrets from everything the caller supplied: every value the store
// holds or has held, every value in the request, and token-shaped strings.
func (s *Server) record(req *proto.Request, events []audit.Event) error {
	r := newRedactor(s.knownValues(req))
	id := store.NewID()
	for i := range events {
		e := &events[i]
		e.Host = s.host
		e.Request = id
		e.Argv = r.applyJSONList(e.Argv, 2000)
		e.Parent = r.apply(e.Parent, 4000)
		e.Reason = r.apply(e.Reason, 500)
		e.Detail = r.apply(e.Detail, 500)
		e.Key = r.apply(e.Key, 128)
		e.Session = r.apply(e.Session, 200)
		e.Pane = r.apply(e.Pane, 100)
		e.Env = r.apply(e.Env, 2000)
		e.Cwd = r.apply(e.Cwd, 1000)
		e.Repo = r.apply(e.Repo, 1000)
		e.Branch = r.apply(e.Branch, 200)
		e.Exe = r.apply(e.Exe, 1000)
		e.Agent = r.apply(e.Agent, 64)
		e.AgentVersion = r.apply(e.AgentVersion, 64)
		e.Ancestry = r.apply(e.Ancestry, 4000)
	}
	_, err := s.log.Append(events)
	if err != nil {
		s.logger.Printf("audit log write failed: %v", err)
	}
	return err
}

// knownValues lists every value the daemon knows: all decrypted versions, and
// whatever the request carries.
func (s *Server) knownValues(req *proto.Request) []nameValue {
	var out []nameValue
	for _, v := range s.cache {
		if v.Body != nil && v.Body.Value != "" {
			out = append(out, nameValue{v.Name, v.Body.Value})
		}
	}
	if req != nil {
		if req.Value != nil && *req.Value != "" {
			n := req.Name
			if !store.ValidName(n) {
				n = "value"
			}
			out = append(out, nameValue{n, *req.Value})
		}
		for _, e := range req.Entries {
			if store.ValidName(e.Name) {
				out = append(out, nameValue{e.Name, e.Value})
			}
		}
		if req.Identity != "" {
			out = append(out, nameValue{"store_key", req.Identity})
		}
		for _, v := range req.Redact {
			out = append(out, nameValue{"passphrase", v})
		}
	}
	out = append(out, s.redactExtra...)
	return out
}

func fail(code int, format string, args ...any) *proto.Response {
	return &proto.Response{Error: fmt.Sprintf(format, args...), Code: code}
}
