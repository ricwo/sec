// Package store keeps secrets on disk as immutable, encrypted version files.
//
// Layout:
//
//	sec.json                  store id, format and the public recipient
//	unlock/<label>.age        the store identity, encrypted to one unlock method
//	unlock/<label>.revoked    marks an unlock method as removed
//	keys/<NAME>/<id>.sec      one file per version of a secret
//
// Files are written once and never changed, so copying the files one side lacks
// in either direction is a complete, conflict-free sync. Two machines changing
// the same secret concurrently leave it with two heads, which sec reports as a
// conflict until one is chosen.
package store

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// Meta is sec.json.
type Meta struct {
	Format    int       `json:"format"`
	ID        string    `json:"id"`
	Recipient string    `json:"recipient"`
	Created   time.Time `json:"created"`
}

// Store is a store directory.
type Store struct {
	Dir  string
	Meta *Meta
}

// ErrNoStore means the directory holds no store.
var ErrNoStore = errors.New("no sec store")

// Exists reports whether dir holds a store.
func Exists(dir string) bool {
	_, err := os.Stat(filepath.Join(dir, "sec.json"))
	return err == nil
}

// Open opens an existing store.
func Open(dir string) (*Store, error) {
	data, err := os.ReadFile(filepath.Join(dir, "sec.json"))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("%w at %s", ErrNoStore, dir)
	}
	if err != nil {
		return nil, err
	}
	var m Meta
	if err := json.Unmarshal(data, &m); err != nil {
		return nil, fmt.Errorf("%s: %w", filepath.Join(dir, "sec.json"), err)
	}
	if m.Format != 1 {
		return nil, fmt.Errorf("store format %d is newer than this sec understands; upgrade sec", m.Format)
	}
	if _, err := parseRecipient(m.Recipient); err != nil {
		return nil, fmt.Errorf("sec.json: %w", err)
	}
	return &Store{Dir: dir, Meta: &m}, nil
}

// Create makes a new store in dir, encrypted to recipient. dir must not hold one.
func Create(dir, recipient string) (*Store, error) {
	if Exists(dir) {
		return nil, fmt.Errorf("a store already exists at %s", dir)
	}
	if _, err := parseRecipient(recipient); err != nil {
		return nil, err
	}
	m := &Meta{Format: 1, ID: NewID(), Recipient: recipient, Created: time.Now().UTC().Truncate(time.Second)}
	data, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return nil, err
	}
	for _, d := range []string{dir, filepath.Join(dir, "keys"), filepath.Join(dir, "unlock")} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			return nil, err
		}
	}
	if err := WriteFileAtomic(filepath.Join(dir, "sec.json"), append(data, '\n')); err != nil {
		return nil, err
	}
	return &Store{Dir: dir, Meta: m}, nil
}

// WriteFileAtomic writes data to path with mode 0600 through a temporary file in
// the same directory, so readers never see a partial file.
func WriteFileAtomic(path string, data []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".sec-tmp-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err := f.Chmod(0o600); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// VersionPath returns where a version of name with id lives.
func (s *Store) VersionPath(name, id string) string {
	return filepath.Join(s.Dir, "keys", name, id+".sec")
}

// Version is a version file read from disk. Body is nil until it is decrypted.
type Version struct {
	Header
	Path string
	Body *Body
	// Raw holds the file contents, kept so a locked reader can decrypt later.
	Raw []byte
	// Err is set when the version could not be verified or decrypted.
	Err string
	// stamp is the file's size and modification time when it was read.
	stamp string
}

// Problem is a file the store could not read. Name and ID are set when the
// file's location says which version it should be.
type Problem struct {
	Path string
	Name string
	ID   string
	Err  string
}

// MaxFileSize bounds every store file. Versions are a few kilobytes.
const MaxFileSize = 1 << 20

func readSmall(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, errors.New("not a regular file")
	}
	if fi.Size() > MaxFileSize {
		return nil, fmt.Errorf("larger than %d bytes", MaxFileSize)
	}
	return io.ReadAll(io.LimitReader(f, MaxFileSize+1))
}

// Scan reads every version header in the store. It does not decrypt anything.
// Files it cannot parse are returned as problems and otherwise ignored.
func (s *Store) Scan(cache map[string]*Version) (map[string][]*Version, []Problem, error) {
	out := map[string][]*Version{}
	var problems []Problem
	names, err := os.ReadDir(filepath.Join(s.Dir, "keys"))
	if errors.Is(err, fs.ErrNotExist) {
		return out, nil, nil
	}
	if err != nil {
		return nil, nil, err
	}
	for _, n := range names {
		if !n.IsDir() || !ValidName(n.Name()) {
			continue
		}
		dir := filepath.Join(s.Dir, "keys", n.Name())
		files, err := os.ReadDir(dir)
		if err != nil {
			problems = append(problems, Problem{Path: dir, Name: n.Name(), Err: err.Error()})
			continue
		}
		for _, f := range files {
			id, ok := strings.CutSuffix(f.Name(), ".sec")
			if !ok || !ValidID(id) || f.IsDir() {
				continue
			}
			path := filepath.Join(dir, f.Name())
			stamp := ""
			if info, err := f.Info(); err == nil {
				stamp = fmt.Sprintf("%d:%d", info.Size(), info.ModTime().UnixNano())
			}
			if v, ok := cache[path]; ok && v.stamp == stamp {
				out[n.Name()] = append(out[n.Name()], v)
				continue
			}
			data, err := readSmall(path)
			if err != nil {
				problems = append(problems, Problem{Path: path, Name: n.Name(), ID: id, Err: err.Error()})
				continue
			}
			raw, err := parseVersion(data)
			if err != nil {
				problems = append(problems, Problem{Path: path, Name: n.Name(), ID: id, Err: err.Error()})
				continue
			}
			if raw.Header.Name != n.Name() || raw.Header.ID != id {
				problems = append(problems, Problem{Path: path, Name: n.Name(), ID: id, Err: "header does not match the file's location"})
				continue
			}
			v := &Version{Header: raw.Header, Path: path, Raw: data, stamp: stamp}
			if cache != nil {
				cache[path] = v
			}
			out[n.Name()] = append(out[n.Name()], v)
		}
	}
	return out, problems, nil
}

// Decrypt verifies and decrypts v in place.
func (k *Keys) Decrypt(v *Version) error {
	if v.Body != nil {
		return nil
	}
	h, b, err := k.Open(v.Raw)
	if err != nil {
		return err
	}
	if h.ID != v.ID || h.Name != v.Name {
		return errors.New("header changed")
	}
	v.Body = b
	return nil
}

// Write seals a new version of name and stores it. parents are the versions it
// replaces; pass the current heads.
func (s *Store) Write(k *Keys, name string, parents []string, op, host, by string, body Body) (*Version, error) {
	if !ValidName(name) {
		return nil, fmt.Errorf("%q is not a valid name: use letters, digits and _, starting with a letter or _", name)
	}
	h := &Header{
		ID:      NewID(),
		Name:    name,
		Parents: append([]string{}, parents...),
		Time:    time.Now().UTC(),
		Host:    host,
		By:      by,
		Op:      op,
	}
	sort.Strings(h.Parents)
	data, err := k.Seal(h, body)
	if err != nil {
		return nil, err
	}
	path := s.VersionPath(name, h.ID)
	if err := WriteFileAtomic(path, data); err != nil {
		return nil, err
	}
	return &Version{Header: *h, Path: path, Body: &body, Raw: data}, nil
}

// UnlockMethod is one unlock file.
type UnlockMethod struct {
	Label string
	Path  string   // empty when only a revocation marker is left
	Types []string // recipient types the store identity is wrapped to
	// Revoked is set when a revocation marker exists. Markers travel with sync
	// and anyone can write a file, so a marker counts only once it verifies
	// against the store key (Keys.VerifyRevocation).
	Revoked bool
	Marker  []byte
	// Data is the unlock file's content, empty when only a marker is left.
	Data []byte
}

// UnlockMethods lists unlock files, including revoked ones.
func (s *Store) UnlockMethods() ([]UnlockMethod, error) {
	dir := filepath.Join(s.Dir, "unlock")
	entries, err := os.ReadDir(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	revoked := map[string][]byte{}
	for _, e := range entries {
		if l, ok := strings.CutSuffix(e.Name(), ".revoked"); ok && ValidLabel(l) {
			data, _ := readSmall(filepath.Join(dir, e.Name()))
			revoked[l] = append([]byte{}, data...)
		}
	}
	var out []UnlockMethod
	seen := map[string]bool{}
	for _, e := range entries {
		l, ok := strings.CutSuffix(e.Name(), ".age")
		if !ok || !ValidLabel(l) {
			continue
		}
		path := filepath.Join(dir, e.Name())
		data, err := readSmall(path)
		if err != nil {
			continue
		}
		seen[l] = true
		marker, isRevoked := revoked[l]
		out = append(out, UnlockMethod{Label: l, Path: path, Types: StanzaTypes(data), Revoked: isRevoked, Marker: marker, Data: data})
	}
	for l, marker := range revoked {
		if !seen[l] {
			out = append(out, UnlockMethod{Label: l, Revoked: true, Marker: marker})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Label < out[j].Label })
	return out, nil
}

// AddUnlock writes an unlock file. The label must be new.
func (s *Store) AddUnlock(label string, data []byte) error {
	if !ValidLabel(label) {
		return fmt.Errorf("%q is not a valid label: use lowercase letters, digits, '.', '_' and '-'", label)
	}
	ms, err := s.UnlockMethods()
	if err != nil {
		return err
	}
	for _, m := range ms {
		if m.Label == label {
			return fmt.Errorf("an unlock method named %s exists (labels are never reused, even after removal)", label)
		}
	}
	return WriteFileAtomic(filepath.Join(s.Dir, "unlock", label+".age"), data)
}

// RevokeUnlock removes an unlock method: it deletes the unlock file here and
// leaves a marker, authenticated with the store key and bound to that exact
// file, that sync carries to the other machines.
//
// This retires a way in; it does not lock out anyone who already holds the
// store key or a copy of the unlock file. Only rotating the store key does.
func (s *Store) RevokeUnlock(k *Keys, label string) error {
	path := filepath.Join(s.Dir, "unlock", label+".age")
	data, err := readSmall(path)
	if err != nil {
		return err
	}
	if err := WriteFileAtomic(filepath.Join(s.Dir, "unlock", label+".revoked"), k.RevocationMarker(label, data)); err != nil {
		return err
	}
	return os.Remove(path)
}

// PruneRevoked deletes unlock files whose removal marker verifies for exactly
// that file, except keep: the method this machine was unlocked with is never
// removed by a marker, so a marker cannot lock out the person using it. Markers
// that do not verify are ignored. It returns the labels it pruned.
func (s *Store) PruneRevoked(k *Keys, keep string) ([]string, error) {
	ms, err := s.UnlockMethods()
	if err != nil {
		return nil, err
	}
	var pruned []string
	for _, m := range ms {
		if !m.Revoked || m.Path == "" || m.Label == keep || !k.VerifyRevocation(m.Label, m.Data, m.Marker) {
			continue
		}
		if err := os.Remove(m.Path); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return pruned, err
		}
		pruned = append(pruned, m.Label)
	}
	return pruned, nil
}

// Pin is this machine's record of which store it trusts: the id and the public
// key from sec.json as they were when the machine first used the store.
// sec.json lives in the store directory, which may be synced or backed up
// somewhere others can write, so after the first use the pin decides which
// key counts as the store's key, not sec.json.
type Pin struct {
	Meta
	Dir string `json:"dir"`
}

// OpenPinned opens the store in dir and applies the pin at pinPath, creating
// the pin on first use. When sec.json disagrees with the pin, the pin wins and
// a warning says so.
func OpenPinned(dir, pinPath string) (*Store, string, error) {
	abs := resolveDir(dir)
	var pin Pin
	pinned := false
	if data, err := os.ReadFile(pinPath); err == nil && json.Unmarshal(data, &pin) == nil && pin.Dir == abs && pin.ID != "" {
		pinned = true
	}
	st, err := Open(dir)
	if !pinned {
		if err != nil {
			return nil, "", err
		}
		return st, "", WritePin(pinPath, dir, st.Meta)
	}
	if !Exists(dir) {
		return nil, "", fmt.Errorf("%w at %s", ErrNoStore, dir)
	}
	m := pin.Meta
	switch {
	case err != nil:
		return &Store{Dir: dir, Meta: &m}, fmt.Sprintf("sec.json in %s cannot be read; using this machine's record of the store (id %s)", dir, pin.ID), nil
	case pin.ID != st.Meta.ID || pin.Recipient != st.Meta.Recipient:
		return &Store{Dir: dir, Meta: &m}, fmt.Sprintf("sec.json in %s does not match this machine's record of the store (id %s); using the record. If the store was rekeyed on another machine, run `sec init --trust` here", dir, pin.ID), nil
	}
	return st, "", nil
}

// WritePin records m as the trusted store for dir.
func WritePin(pinPath, dir string, m *Meta) error {
	data, err := json.MarshalIndent(Pin{Meta: *m, Dir: resolveDir(dir)}, "", "  ")
	if err != nil {
		return err
	}
	return WriteFileAtomic(pinPath, append(data, '\n'))
}

func resolveDir(dir string) string {
	abs, err := filepath.Abs(dir)
	if err != nil {
		abs = dir
	}
	if r, err := filepath.EvalSymlinks(abs); err == nil {
		return r
	}
	return filepath.Clean(abs)
}

// ParseVersion reads a version file's header without decrypting it, and checks
// that it belongs at path (keys/<NAME>/<id>.sec, relative to the store).
func ParseVersion(rel string, data []byte) (*Version, error) {
	raw, err := parseVersion(data)
	if err != nil {
		return nil, err
	}
	want := filepath.ToSlash(filepath.Join("keys", raw.Header.Name, raw.Header.ID+".sec"))
	if filepath.ToSlash(rel) != want {
		return nil, errors.New("header does not match the file's location")
	}
	return &Version{Header: raw.Header, Path: rel, Raw: data}, nil
}

// Reseal writes v again with the keys k into the store s, keeping its id,
// parents, time, host, author and operation. It is how a store moves to a new
// store key (sec rekey) without losing history.
func (s *Store) Reseal(k *Keys, v *Version) error {
	if v.Body == nil {
		return errors.New("version not decrypted")
	}
	h := v.Header
	h.Body, h.Payload = "", ""
	data, err := k.Seal(&h, *v.Body)
	if err != nil {
		return err
	}
	return WriteFileAtomic(s.VersionPath(h.Name, h.ID), data)
}

// CreateWithID makes a new store like Create, with a given id.
func CreateWithID(dir, recipient, id string) (*Store, error) {
	st, err := Create(dir, recipient)
	if err != nil {
		return nil, err
	}
	st.Meta.ID = id
	data, err := json.MarshalIndent(st.Meta, "", "  ")
	if err != nil {
		return nil, err
	}
	return st, WriteFileAtomic(filepath.Join(dir, "sec.json"), append(data, '\n'))
}
