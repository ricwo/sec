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
}

// Problem is a file the store could not read.
type Problem struct {
	Path string
	Err  string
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
			return nil, nil, err
		}
		for _, f := range files {
			id, ok := strings.CutSuffix(f.Name(), ".sec")
			if !ok || !ValidID(id) || f.IsDir() {
				continue
			}
			path := filepath.Join(dir, f.Name())
			if v, ok := cache[path]; ok {
				out[n.Name()] = append(out[n.Name()], v)
				continue
			}
			data, err := os.ReadFile(path)
			if err != nil {
				problems = append(problems, Problem{path, err.Error()})
				continue
			}
			raw, err := parseVersion(data)
			if err != nil {
				problems = append(problems, Problem{path, err.Error()})
				continue
			}
			if raw.Header.Name != n.Name() || raw.Header.ID != id {
				problems = append(problems, Problem{path, "header does not match the file's location"})
				continue
			}
			v := &Version{Header: raw.Header, Path: path, Raw: data}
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
	Label   string
	Path    string
	Types   []string // recipient types the store identity is wrapped to
	Revoked bool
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
	revoked := map[string]bool{}
	for _, e := range entries {
		if l, ok := strings.CutSuffix(e.Name(), ".revoked"); ok && ValidLabel(l) {
			revoked[l] = true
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
		data, err := os.ReadFile(path)
		if err != nil {
			return nil, err
		}
		seen[l] = true
		out = append(out, UnlockMethod{Label: l, Path: path, Types: StanzaTypes(data), Revoked: revoked[l]})
	}
	for l := range revoked {
		if !seen[l] {
			out = append(out, UnlockMethod{Label: l, Revoked: true})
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

// RevokeUnlock marks an unlock method removed and deletes its file. The marker
// travels with sync, so the file is removed everywhere.
func (s *Store) RevokeUnlock(label string) error {
	if err := WriteFileAtomic(filepath.Join(s.Dir, "unlock", label+".revoked"), nil); err != nil {
		return err
	}
	return s.PruneRevoked()
}

// PruneRevoked deletes unlock files that have a revocation marker.
func (s *Store) PruneRevoked() error {
	ms, err := s.UnlockMethods()
	if err != nil {
		return err
	}
	for _, m := range ms {
		if m.Revoked && m.Path != "" {
			if err := os.Remove(m.Path); err != nil && !errors.Is(err, fs.ErrNotExist) {
				return err
			}
		}
	}
	return nil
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
