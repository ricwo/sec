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

	mu         sync.Mutex
	keys       *store.Keys
	unlockedAt time.Time
	expires    time.Time
	cache      map[string]*store.Version
	entries    map[string]*store.Entry
	problems   []store.Problem
	stop       chan struct{}
}

// New prepares a server for the store in dirs.
func New(dirs paths.Dirs, version string, logger *log.Logger) (*Server, error) {
	st, err := store.Open(dirs.Store)
	if err != nil {
		return nil, err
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
	if err := os.MkdirAll(filepath.Dir(dirs.Sock), 0o700); err != nil {
		return err
	}
	os.Remove(dirs.Sock) // stale: we hold the lock, so no daemon owns it
	l, err := net.Listen("unix", dirs.Sock)
	if err != nil {
		return err
	}
	if err := os.Chmod(dirs.Sock, 0o600); err != nil {
		l.Close()
		return err
	}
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
	os.Remove(dirs.Sock)
	return err
}

// Serve accepts connections until l is closed.
func (s *Server) Serve(l net.Listener) error {
	for {
		c, err := l.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return nil
			}
			return err
		}
		go s.handleConn(c)
	}
}

func (s *Server) handleConn(c net.Conn) {
	defer c.Close()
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
	enc := json.NewEncoder(c)
	if uid != os.Getuid() {
		enc.Encode(proto.Response{Error: "permission denied", Code: proto.CodeError})
		return
	}
	var req proto.Request
	if err := json.NewDecoder(bufio.NewReader(io.LimitReader(c, 16<<20))).Decode(&req); err != nil {
		enc.Encode(proto.Response{Error: "bad request: " + err.Error(), Code: proto.CodeError})
		return
	}
	resp := s.Handle(&req, func() *caller { return inspectCaller(pid, uid, req.Cwd, req.Reason) })
	if err := enc.Encode(resp); err != nil {
		s.logger.Printf("writing response: %v", err)
	}
}

// Handle answers one request. who is called at most once, when the request needs
// to know its caller.
func (s *Server) Handle(req *proto.Request, who func() *caller) *proto.Response {
	if req.Store != "" && resolve(req.Store) != s.storeDir {
		return fail(proto.CodeError, "this daemon serves %s, not %s. Stop it with `sec daemon --stop`, or point SEC_SOCK elsewhere", s.storeDir, req.Store)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.expires.IsZero() && time.Now().After(s.expires) {
		s.lockLocked()
		s.logger.Printf("locked: unlock period ended")
	}
	if err := s.refresh(); err != nil {
		return fail(proto.CodeError, "reading the store: %v", err)
	}
	h, ok := handlers[req.Op]
	if !ok {
		return fail(proto.CodeError, "unknown request %q (is the daemon older than this sec? run `sec daemon --stop`)", req.Op)
	}
	var c *caller
	if h.needsCaller {
		c = who()
		if req.Reason != "" {
			c.reason = req.Reason
		}
	}
	return h.fn(s, req, c)
}

// refresh picks up versions written since the last request, by this daemon or
// by anything else (sync, Syncthing), and decrypts them if unlocked.
func (s *Server) refresh() error {
	byName, problems, err := s.st.Scan(s.cache)
	if err != nil {
		return err
	}
	// Forget cached files that are gone (removed by hand, or a pruned store).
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
	if s.keys != nil {
		for name, vs := range byName {
			kept := vs[:0]
			for _, v := range vs {
				if err := s.keys.Decrypt(v); err != nil {
					problems = append(problems, store.Problem{Path: v.Path, Err: err.Error()})
					delete(s.cache, v.Path)
					continue
				}
				kept = append(kept, v)
			}
			byName[name] = kept
		}
	}
	s.entries = store.BuildAll(byName)
	s.problems = problems
	return nil
}

func (s *Server) unlock(identity string, ttl time.Duration) error {
	k, err := store.NewKeys(s.st.Meta, identity)
	if err != nil {
		return err
	}
	s.keys = k
	s.unlockedAt = time.Now()
	s.expires = time.Time{}
	if ttl > 0 {
		s.expires = s.unlockedAt.Add(ttl)
	}
	return s.refresh()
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
			if !s.expires.IsZero() && time.Now().After(s.expires) {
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
		if m.Revoked || m.Path == "" || isScrypt(m.Types) {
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
		s.mu.Lock()
		defer s.mu.Unlock()
		if err := s.unlock(identity, 0); err != nil {
			return err
		}
		_, err = s.log.Append([]audit.Event{{
			Host: s.host, Request: store.NewID(), Op: proto.OpUnlock, Outcome: audit.OK,
			Detail: "at start, with the identity file (unlock method " + m.Label + ")", PeerPID: os.Getpid(), PeerUID: os.Getuid(),
		}})
		s.logger.Printf("unlocked with the identity file (%s)", m.Label)
		return err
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

// record writes audit rows for a request, filling in what is common to all.
func (s *Server) record(events []audit.Event) error {
	req := store.NewID()
	for i := range events {
		events[i].Host = s.host
		events[i].Request = req
	}
	_, err := s.log.Append(events)
	if err != nil {
		s.logger.Printf("audit log write failed: %v", err)
	}
	return err
}

func fail(code int, format string, args ...any) *proto.Response {
	return &proto.Response{Error: fmt.Sprintf(format, args...), Code: code}
}
