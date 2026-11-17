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
	Machine  string   `json:"machine,omitempty"`
	Files    []File   `json:"files,omitempty"`
	Get      []string `json:"get,omitempty"`
	Init     bool     `json:"init,omitempty"`
	Rejected []string `json:"rejected,omitempty"`
	Repaired []string `json:"repaired,omitempty"`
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
// a store has an empty inventory. Files too large to be store files are left out.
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
		data, err := readFile(path)
		if err != nil {
			return nil
		}
		out = append(out, File{Path: rel, Sum: sum(data)})
		return nil
	})
	sort.Slice(out, func(i, j int) bool { return out[i].Path < out[j].Path })
	return out, err
}

// readFile reads a store file, refusing anything that is not a small regular file.
func readFile(path string) ([]byte, error) {
	fi, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() || fi.Size() > store.MaxFileSize {
		return nil, errors.New("not a store file")
	}
	return os.ReadFile(path)
}

func resolveDir(dir string) string {
	if r, err := filepath.EvalSymlinks(dir); err == nil {
		return r
	}
	return filepath.Clean(dir)
}

func storeID(dir string) string {
	id, _ := storeState(dir)
	return id
}

// storeState returns the store id in dir: "" with no error when there is no
// store, and an error when sec.json exists but cannot be read (damaged, or a
// newer format), which must not be mistaken for "no store".
func storeState(dir string) (string, error) {
	if !store.Exists(dir) {
		return "", nil
	}
	st, err := store.Open(dir)
	if err != nil {
		return "", err
	}
	return st.Meta.ID, nil
}

// wellFormed reports whether data is a plausible file for path. Without the
// store key nothing more can be checked.
func wellFormed(path string, data []byte) bool {
	switch {
	case strings.HasPrefix(path, "keys/"):
		_, err := store.ParseVersion(path, data)
		return err == nil
	case strings.HasSuffix(path, ".age"):
		return strings.HasPrefix(string(data), "-----BEGIN AGE ENCRYPTED FILE-----")
	}
	return true
}

// accept checks an incoming file before it is written. replace is set when a
// damaged local copy should give way to the incoming one.
func accept(dir string, f File) (replace bool, err error) {
	if !ValidPath(f.Path) {
		return false, errors.New("not a store path")
	}
	if len(f.Data) > store.MaxFileSize {
		return false, errors.New("too large for a store file")
	}
	if sum(f.Data) != f.Sum {
		return false, errors.New("damaged in transit")
	}
	if !wellFormed(f.Path, f.Data) {
		return false, errors.New("not a valid store file")
	}
	if strings.HasPrefix(f.Path, "keys/") {
		name := strings.Split(f.Path, "/")[1]
		if entries, err := os.ReadDir(filepath.Join(dir, "keys")); err == nil {
			for _, e := range entries {
				if e.Name() != name && strings.EqualFold(e.Name(), name) {
					return false, fmt.Errorf("%s differs from %s here only in case, which some filesystems cannot keep apart; rename one of them", name, e.Name())
				}
			}
		}
	}
	if f.Path == "sec.json" {
		if store.Exists(dir) {
			return false, errors.New("this side already has a store")
		}
		var m store.Meta
		if err := json.Unmarshal(f.Data, &m); err != nil || m.ID == "" {
			return false, errors.New("not a store description")
		}
	}
	existing, err := os.ReadFile(filepath.Join(dir, filepath.FromSlash(f.Path)))
	if err != nil {
		return false, nil
	}
	if sum(existing) == f.Sum {
		return false, nil
	}
	if !wellFormed(f.Path, existing) {
		return true, nil
	}
	return false, errors.New("a different file with this name exists here; store files never change, so one copy is damaged")
}

// write stores incoming files, sec.json last so a half-received clone is not
// mistaken for a store. It returns the paths it refused (with reasons) and the
// damaged local files it replaced.
func write(dir string, files []File) (rejected, repaired []string, err error) {
	sort.SliceStable(files, func(i, j int) bool { return files[j].Path == "sec.json" && files[i].Path != "sec.json" })
	for _, f := range files {
		replace, err := accept(dir, f)
		if err != nil {
			rejected = append(rejected, f.Path+": "+err.Error())
			continue
		}
		dst := filepath.Join(dir, filepath.FromSlash(f.Path))
		if _, err := os.Lstat(dst); err == nil && !replace {
			continue
		}
		if err := store.WriteFileAtomic(dst, f.Data); err != nil {
			return rejected, repaired, err
		}
		if replace {
			repaired = append(repaired, f.Path)
		}
	}
	return rejected, repaired, nil
}

func read(dir string, paths []string) ([]File, error) {
	var out []File
	for _, p := range paths {
		if !ValidPath(p) {
			continue
		}
		data, err := readFile(filepath.Join(dir, filepath.FromSlash(p)))
		if err != nil {
			continue
		}
		out = append(out, File{Path: p, Sum: sum(data), Data: data})
	}
	return out, nil
}

// maxMessage bounds one protocol message.
const maxMessage = 256 << 20

type conn struct {
	r   *bufio.Reader
	enc *json.Encoder
}

func newConn(r io.Reader, w io.Writer) *conn {
	return &conn{r: bufio.NewReader(r), enc: json.NewEncoder(w)}
}

func (c *conn) recv() (*message, error) {
	var line []byte
	for {
		chunk, err := c.r.ReadSlice('\n')
		line = append(line, chunk...)
		if len(line) > maxMessage {
			return nil, errors.New("message too large")
		}
		if errors.Is(err, bufio.ErrBufferFull) {
			continue
		}
		if err != nil {
			if errors.Is(err, io.EOF) && len(line) > 0 {
				return nil, io.ErrUnexpectedEOF
			}
			return nil, err
		}
		break
	}
	var m message
	if err := json.Unmarshal(line, &m); err != nil {
		return nil, err
	}
	if m.Type == "error" {
		return nil, errors.New(m.Error)
	}
	return &m, nil
}

// Serve answers one sync session for the store in dir. machine identifies this
// machine, so a client can tell it is talking to itself.
func Serve(dir, host, machine string, r io.Reader, w io.Writer) error {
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
	id, err := storeState(dir)
	if err != nil {
		return failf("the store on %s cannot be read (%v); sync refuses to mix it with another", host, err)
	}
	if id != "" && hello.Store != "" && id != hello.Store {
		return failf("%s holds a different store (%s, not %s). Stores with different ids never sync. If one of them was rekeyed, switch the other with `sec init --from HOST --replace`", host, id, hello.Store)
	}
	inv, err := Inventory(dir)
	if err != nil {
		return failf("reading the store on %s: %v", host, err)
	}
	if err := c.enc.Encode(message{Type: "hello", Version: Version, Store: id, Host: host, Dir: resolveDir(dir), Machine: machine, Files: inv}); err != nil {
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
			rejected, repaired, err := write(dir, m.Files)
			if err != nil {
				return failf("writing to %s: %v", host, err)
			}
			files, err := read(dir, m.Get)
			if err != nil {
				return failf("reading on %s: %v", host, err)
			}
			if err := c.enc.Encode(message{Type: "exchanged", Files: files, Rejected: rejected, Repaired: repaired}); err != nil {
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

// Open starts a session over r and w. closer is closed by Close. machine
// identifies this machine.
func Open(dir, host, machine string, r io.Reader, w io.Writer, closer io.Closer) (*Session, error) {
	local, err := storeState(dir)
	if err != nil {
		return nil, fmt.Errorf("the store here cannot be read: %w", err)
	}
	c := newConn(r, w)
	s := &Session{dir: dir, c: c, closer: closer, LocalStore: local, RemoteFiles: map[string]string{}}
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
	if machine != "" && m.Machine == machine && m.Dir == resolveDir(dir) {
		return nil, errors.New("that is this machine's own store")
	}
	for _, f := range m.Files {
		if ValidPath(f.Path) {
			s.RemoteFiles[f.Path] = f.Sum
		}
	}
	if s.LocalStore != "" && s.RemoteStore != "" && s.LocalStore != s.RemoteStore {
		return nil, fmt.Errorf("%s holds a different store (%s, here %s). Stores with different ids never sync. If one of them was rekeyed, switch the other with `sec init --from HOST --replace`", s.RemoteHost, s.RemoteStore, s.LocalStore)
	}
	return s, nil
}

// Round is what one exchange did.
type Round struct {
	Sent     []string                  // paths sent (in a dry run: that would be sent)
	Received map[string]*store.Version // versions received, by path
	Unlocks  []string                  // unlock files received
	Rejected []string                  // files either side refused, with reasons
	Repaired []string                  // damaged copies replaced, "here: path" or "there: path"
	Mismatch []string                  // same path, different content, neither copy damaged
}

// Exchange sends the files the other side lacks and fetches the ones this side
// lacks. Files present on both sides with different content are exchanged too,
// so whichever side holds a damaged copy gets the good one. With dryRun,
// nothing is sent and fetched files are not written. Creating a store on an
// empty side requires init.
func (s *Session) Exchange(dryRun, init bool) (*Round, error) {
	local, err := Inventory(s.dir)
	if err != nil {
		return nil, err
	}
	have := map[string]string{}
	for _, f := range local {
		have[f.Path] = f.Sum
	}
	r := &Round{Received: map[string]*store.Version{}}
	var put, get []string
	mismatch := map[string]bool{}
	for _, f := range local {
		if rs, ok := s.RemoteFiles[f.Path]; !ok {
			put = append(put, f.Path)
		} else if rs != f.Sum {
			mismatch[f.Path] = true
			put = append(put, f.Path)
		}
	}
	for p := range s.RemoteFiles {
		if l, ok := strings.CutSuffix(p, ".age"); ok {
			if _, removed := have[l+".revoked"]; removed {
				continue // removed here; do not fetch it back
			}
		}
		if hs, ok := have[p]; !ok || hs != s.RemoteFiles[p] {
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
	if dryRun {
		for _, p := range put {
			if !mismatch[p] {
				r.Sent = append(r.Sent, p)
			}
		}
	} else if files, err = read(s.dir, put); err != nil {
		return nil, err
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
		p, _, _ := strings.Cut(rj, ":")
		rejectedThere[p] = true
		if !mismatch[p] {
			r.Rejected = append(r.Rejected, s.RemoteHost+": "+rj)
		}
	}
	for _, p := range m.Repaired {
		r.Repaired = append(r.Repaired, "there: "+p)
	}
	for _, f := range files {
		if !rejectedThere[f.Path] {
			s.RemoteFiles[f.Path] = f.Sum
			if !mismatch[f.Path] {
				r.Sent = append(r.Sent, f.Path)
			}
		}
	}
	wanted := map[string]bool{}
	for _, p := range get {
		wanted[p] = true
	}
	var incoming []File
	for _, f := range m.Files {
		if !wanted[f.Path] {
			continue // only what was asked for
		}
		incoming = append(incoming, f)
		if mismatch[f.Path] {
			continue // a repair, not a change
		}
		if strings.HasPrefix(f.Path, "keys/") {
			if v, err := store.ParseVersion(f.Path, f.Data); err == nil {
				r.Received[f.Path] = v
			}
		} else if strings.HasPrefix(f.Path, "unlock/") {
			r.Unlocks = append(r.Unlocks, f.Path)
		}
	}
	if dryRun {
		// Say what the real run would do with copies that differ.
		for _, f := range incoming {
			if !mismatch[f.Path] {
				continue
			}
			mine, _ := os.ReadFile(filepath.Join(s.dir, filepath.FromSlash(f.Path)))
			switch {
			case !wellFormed(f.Path, mine) && wellFormed(f.Path, f.Data):
				r.Repaired = append(r.Repaired, "here: "+f.Path)
			case wellFormed(f.Path, mine) && !wellFormed(f.Path, f.Data):
				r.Repaired = append(r.Repaired, "there: "+f.Path)
			default:
				r.Mismatch = append(r.Mismatch, f.Path)
			}
		}
		return r, nil
	}
	rejected, repaired, err := write(s.dir, incoming)
	if err != nil {
		return nil, err
	}
	rejectedHere := map[string]bool{}
	for _, rj := range rejected {
		p, _, _ := strings.Cut(rj, ":")
		rejectedHere[p] = true
		if !mismatch[p] {
			r.Rejected = append(r.Rejected, "here: "+rj)
		}
		delete(r.Received, p)
	}
	for _, p := range repaired {
		r.Repaired = append(r.Repaired, "here: "+p)
	}
	for p := range mismatch {
		if rejectedHere[p] && rejectedThere[p] {
			r.Mismatch = append(r.Mismatch, p)
		}
	}
	sort.Strings(r.Mismatch)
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
