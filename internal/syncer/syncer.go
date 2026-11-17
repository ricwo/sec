// Package syncer exchanges store files between two machines.
//
// Store files never change once written, so a sync is a union: each side sends
// the files the other lacks. Nothing is overwritten and nothing can be lost.
// Secrets changed on both machines since they last met end up with two heads,
// which the caller reports and helps resolve.
//
// The protocol is JSON lines over any byte stream, normally `ssh HOST sec sync
// --serve`:
//
//	client → hello {store id, host}
//	server → hello {store id, host, inventory of paths and hashes}
//	client → exchange {files to put, paths to get}   (repeatable)
//	server → exchanged {requested files, rejected paths}
//	client → bye
package syncer

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/ricwo/sec/internal/store"
)

// Version is the protocol version.
const Version = 1

// File is a store file, by path relative to the store.
type File struct {
	Path string `json:"path"`
	Sum  string `json:"sum"`
	Data []byte `json:"data,omitempty"`
}

type message struct {
	Type     string   `json:"type"`
	Version  int      `json:"version,omitempty"`
	Store    string   `json:"store,omitempty"`
	Host     string   `json:"host,omitempty"`
	Dir      string   `json:"dir,omitempty"`
	Files    []File   `json:"files,omitempty"`
	Get      []string `json:"get,omitempty"`
	Init     bool     `json:"init,omitempty"`
	Rejected []string `json:"rejected,omitempty"`
	Error    string   `json:"error,omitempty"`
}

var pathRE = regexp.MustCompile(`^(sec\.json|unlock/[a-z0-9][a-z0-9._-]{0,63}\.(age|revoked)|keys/[A-Za-z_][A-Za-z0-9_]{0,127}/[0-9a-f-]{36}\.sec)$`)

// ValidPath reports whether p is a path sync may read or write.
func ValidPath(p string) bool {
	if !pathRE.MatchString(p) {
		return false
	}
	if strings.HasPrefix(p, "keys/") {
		return store.ValidID(strings.TrimSuffix(filepath.Base(p), ".sec"))
	}
	return true
}

func sum(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

// Inventory lists the store files in dir with their hashes. A directory without
// a store has an empty inventory.
func Inventory(dir string) ([]File, error) {
	var out []File
	if !store.Exists(dir) {
		return nil, nil
	}
	err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			return nil
		}
		rel, err := filepath.Rel(dir, path)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		if !ValidPath(rel) {
			return nil
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		out = append(out, File{Path: rel, Sum: sum(data)})
		return nil
	})
	sort.Slice(out, func(i, j int) bool { return out[i].Path < out[j].Path })
	return out, err
}

func resolveDir(dir string) string {
	if r, err := filepath.EvalSymlinks(dir); err == nil {
		return r
	}
	return filepath.Clean(dir)
}

func storeID(dir string) string {
	st, err := store.Open(dir)
	if err != nil {
		return ""
	}
	return st.Meta.ID
}

// accept checks an incoming file before it is written.
func accept(dir string, f File) error {
	if !ValidPath(f.Path) {
		return errors.New("not a store path")
	}
	if sum(f.Data) != f.Sum {
		return errors.New("damaged in transit")
	}
	switch {
	case strings.HasPrefix(f.Path, "keys/"):
		if _, err := store.ParseVersion(f.Path, f.Data); err != nil {
			return err
		}
	case strings.HasSuffix(f.Path, ".age"):
		if !strings.HasPrefix(string(f.Data), "-----BEGIN AGE ENCRYPTED FILE-----") {
			return errors.New("not an armored age file")
		}
	case f.Path == "sec.json":
		if store.Exists(dir) {
			return errors.New("this side already has a store")
		}
		var m store.Meta
		if err := json.Unmarshal(f.Data, &m); err != nil || m.ID == "" {
			return errors.New("not a store description")
		}
	}
	existing, err := os.ReadFile(filepath.Join(dir, filepath.FromSlash(f.Path)))
	if err == nil {
		if sum(existing) == f.Sum {
			return nil
		}
		return errors.New("a different file with this name exists here; store files never change, so one copy is damaged")
	}
	return nil
}

// write stores incoming files, sec.json last so a half-received clone is not
// mistaken for a store. It returns the paths it refused, with reasons.
func write(dir string, files []File) (rejected []string, err error) {
	sort.SliceStable(files, func(i, j int) bool { return files[j].Path == "sec.json" && files[i].Path != "sec.json" })
	for _, f := range files {
		if err := accept(dir, f); err != nil {
			rejected = append(rejected, f.Path+": "+err.Error())
			continue
		}
		dst := filepath.Join(dir, filepath.FromSlash(f.Path))
		if _, err := os.Stat(dst); err == nil {
			continue
		}
		if err := store.WriteFileAtomic(dst, f.Data); err != nil {
			return rejected, err
		}
	}
	if store.Exists(dir) {
		st, err := store.Open(dir)
		if err == nil {
			err = st.PruneRevoked()
		}
		if err != nil {
			return rejected, err
		}
	}
	return rejected, nil
}

func read(dir string, paths []string) ([]File, error) {
	var out []File
	for _, p := range paths {
		if !ValidPath(p) {
			continue
		}
		data, err := os.ReadFile(filepath.Join(dir, filepath.FromSlash(p)))
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, err
		}
		out = append(out, File{Path: p, Sum: sum(data), Data: data})
	}
	return out, nil
}

type conn struct {
	dec *json.Decoder
	enc *json.Encoder
}

func newConn(r io.Reader, w io.Writer) *conn {
	return &conn{dec: json.NewDecoder(bufio.NewReader(r)), enc: json.NewEncoder(w)}
}

func (c *conn) recv() (*message, error) {
	var m message
	if err := c.dec.Decode(&m); err != nil {
		return nil, err
	}
	if m.Type == "error" {
		return nil, errors.New(m.Error)
	}
	return &m, nil
}

// Serve answers one sync session for the store in dir.
func Serve(dir, host string, r io.Reader, w io.Writer) error {
	c := newConn(r, w)
	failf := func(format string, args ...any) error {
		msg := fmt.Sprintf(format, args...)
		c.enc.Encode(message{Type: "error", Error: msg})
		return errors.New(msg)
	}
	hello, err := c.recv()
	if err != nil {
		return err
	}
	if hello.Type != "hello" || hello.Version != Version {
		return failf("sync protocol version %d is not supported here (this sec speaks %d); update sec on both machines", hello.Version, Version)
	}
	id := storeID(dir)
	if id != "" && hello.Store != "" && id != hello.Store {
		return failf("%s holds a different store (%s, not %s). Stores with different ids never sync", host, id, hello.Store)
	}
	inv, err := Inventory(dir)
	if err != nil {
		return failf("reading the store on %s: %v", host, err)
	}
	if err := c.enc.Encode(message{Type: "hello", Version: Version, Store: id, Host: host, Dir: resolveDir(dir), Files: inv}); err != nil {
		return err
	}
	for {
		m, err := c.recv()
		if err != nil {
			return err
		}
		switch m.Type {
		case "bye":
			return nil
		case "exchange":
			if storeID(dir) == "" && !m.Init && len(m.Files) > 0 {
				return failf("%s has no store; not creating one without --init", host)
			}
			rejected, err := write(dir, m.Files)
			if err != nil {
				return failf("writing to %s: %v", host, err)
			}
			files, err := read(dir, m.Get)
			if err != nil {
				return failf("reading on %s: %v", host, err)
			}
			if err := c.enc.Encode(message{Type: "exchanged", Files: files, Rejected: rejected}); err != nil {
				return err
			}
		default:
			return failf("unexpected message %q", m.Type)
		}
	}
}

// Session is the client side of a sync.
type Session struct {
	dir    string
	c      *conn
	closer io.Closer
	// Remote describes the other side as it was when the session started.
	RemoteHost  string
	RemoteStore string
	RemoteFiles map[string]string // path → sum, kept up to date as files are sent
	LocalStore  string
}

// Open starts a session over r and w. closer is closed by Close.
func Open(dir, host string, r io.Reader, w io.Writer, closer io.Closer) (*Session, error) {
	c := newConn(r, w)
	s := &Session{dir: dir, c: c, closer: closer, LocalStore: storeID(dir), RemoteFiles: map[string]string{}}
	if err := c.enc.Encode(message{Type: "hello", Version: Version, Store: s.LocalStore, Host: host}); err != nil {
		return nil, err
	}
	m, err := c.recv()
	if err != nil {
		return nil, err
	}
	if m.Type != "hello" || m.Version != Version {
		return nil, fmt.Errorf("the other side speaks sync protocol %d, this sec speaks %d; update sec on both machines", m.Version, Version)
	}
	s.RemoteHost, s.RemoteStore = m.Host, m.Store
	if m.Host == host && m.Dir != "" && m.Dir == resolveDir(dir) {
		return nil, errors.New("that is this machine's own store")
	}
	for _, f := range m.Files {
		if ValidPath(f.Path) {
			s.RemoteFiles[f.Path] = f.Sum
		}
	}
	if s.LocalStore != "" && s.RemoteStore != "" && s.LocalStore != s.RemoteStore {
		return nil, fmt.Errorf("%s holds a different store (%s, here %s). Stores with different ids never sync", s.RemoteHost, s.RemoteStore, s.LocalStore)
	}
	return s, nil
}

// Round is what one exchange did.
type Round struct {
	Sent     []string                  // paths sent
	Received map[string]*store.Version // versions received, by path
	Unlocks  []string                  // unlock files received
	Fetched  map[string][]byte         // every received file, by path (for dry runs)
	Rejected []string                  // files either side refused, with reasons
	Mismatch []string                  // same path, different content on each side
}

// Exchange sends the files the other side lacks and fetches the ones this side
// lacks. With dryRun, nothing is sent and fetched files are not written.
// Creating a store on an empty side requires init.
func (s *Session) Exchange(dryRun, init bool) (*Round, error) {
	local, err := Inventory(s.dir)
	if err != nil {
		return nil, err
	}
	have := map[string]string{}
	for _, f := range local {
		have[f.Path] = f.Sum
	}
	r := &Round{Received: map[string]*store.Version{}, Fetched: map[string][]byte{}}
	var put []string
	for _, f := range local {
		if rs, ok := s.RemoteFiles[f.Path]; !ok {
			put = append(put, f.Path)
		} else if rs != f.Sum {
			r.Mismatch = append(r.Mismatch, f.Path)
		}
	}
	var get []string
	for p := range s.RemoteFiles {
		if _, ok := have[p]; !ok {
			get = append(get, p)
		}
	}
	sort.Strings(get)
	if s.RemoteStore == "" && len(put) > 0 && !init && !dryRun {
		return nil, fmt.Errorf("%s has no store yet", s.RemoteHost)
	}
	if s.LocalStore == "" && len(get) > 0 && !init && !dryRun {
		return nil, errors.New("this machine has no store yet")
	}
	var files []File
	if !dryRun {
		if files, err = read(s.dir, put); err != nil {
			return nil, err
		}
	}
	if len(files) == 0 && len(get) == 0 {
		return r, nil
	}
	if err := s.c.enc.Encode(message{Type: "exchange", Files: files, Get: get, Init: init}); err != nil {
		return nil, err
	}
	m, err := s.c.recv()
	if err != nil {
		return nil, err
	}
	rejectedThere := map[string]bool{}
	for _, rj := range m.Rejected {
		r.Rejected = append(r.Rejected, s.RemoteHost+": "+rj)
		p, _, _ := strings.Cut(rj, ":")
		rejectedThere[p] = true
	}
	for _, f := range files {
		if !rejectedThere[f.Path] {
			r.Sent = append(r.Sent, f.Path)
			s.RemoteFiles[f.Path] = f.Sum
		}
	}
	for _, f := range m.Files {
		r.Fetched[f.Path] = f.Data
		if strings.HasPrefix(f.Path, "keys/") {
			if v, err := store.ParseVersion(f.Path, f.Data); err == nil {
				r.Received[f.Path] = v
			}
		} else if strings.HasPrefix(f.Path, "unlock/") {
			r.Unlocks = append(r.Unlocks, f.Path)
		}
	}
	if dryRun {
		return r, nil
	}
	rejected, err := write(s.dir, m.Files)
	if err != nil {
		return nil, err
	}
	for _, rj := range rejected {
		r.Rejected = append(r.Rejected, "here: "+rj)
		p, _, _ := strings.Cut(rj, ":")
		delete(r.Received, p)
		delete(r.Fetched, p)
	}
	s.LocalStore = storeID(s.dir)
	return r, nil
}

// Close ends the session.
func (s *Session) Close() error {
	err := s.c.enc.Encode(message{Type: "bye"})
	if s.closer != nil {
		if cerr := s.closer.Close(); err == nil {
			err = cerr
		}
	}
	return err
}
