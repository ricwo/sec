package store

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"filippo.io/age"
)

func newStore(t *testing.T) (*Store, *Keys, string) {
	t.Helper()
	id, rcp, err := GenerateIdentity()
	if err != nil {
		t.Fatal(err)
	}
	s, err := Create(filepath.Join(t.TempDir(), "store"), rcp)
	if err != nil {
		t.Fatal(err)
	}
	k, err := NewKeys(s.Meta, id)
	if err != nil {
		t.Fatal(err)
	}
	return s, k, id
}

func scan(t *testing.T, s *Store, k *Keys) map[string]*Entry {
	t.Helper()
	vs, problems, err := s.Scan(nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(problems) > 0 {
		t.Fatalf("problems: %+v", problems)
	}
	for _, list := range vs {
		for _, v := range list {
			if err := k.Decrypt(v); err != nil {
				t.Fatalf("decrypt %s: %v", v.Path, err)
			}
		}
	}
	return BuildAll(vs)
}

func TestSealOpenRoundTrip(t *testing.T) {
	s, k, _ := newStore(t)
	v, err := s.Write(k, "OPENAI_API_KEY", nil, OpSet, "h1", "user", Body{Value: "sk-test 'quoted' \"x\"\nline2", Status: "ACTIVE", Note: "n"})
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(v.Path)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(data, []byte("sk-test")) || bytes.Contains(data, []byte("ACTIVE")) {
		t.Fatal("value or status stored in plaintext")
	}
	h, b, err := k.Open(data)
	if err != nil {
		t.Fatal(err)
	}
	if h.Name != "OPENAI_API_KEY" || b.Value != "sk-test 'quoted' \"x\"\nline2" || b.Status != "ACTIVE" {
		t.Fatalf("round trip: %+v %+v", h, b)
	}
}

func TestIdentityIsPostQuantum(t *testing.T) {
	id, rcp, err := GenerateIdentity()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(id, "AGE-SECRET-KEY-PQ-") {
		t.Fatalf("identity prefix: %.20s", id)
	}
	if !strings.HasPrefix(rcp, "age1pq") {
		t.Fatalf("recipient prefix: %.10s", rcp)
	}
}

func TestWrongStoreKeyRejected(t *testing.T) {
	s, _, _ := newStore(t)
	other, _, _ := GenerateIdentity()
	if _, err := NewKeys(s.Meta, other); err == nil {
		t.Fatal("accepted a key from another store")
	}
}

func TestForgedVersionRejected(t *testing.T) {
	s, k, _ := newStore(t)
	// An attacker knows the public recipient and can encrypt to it, but cannot
	// produce the header mac without the store key.
	evil := &Keys{recipient: k.recipient, mac: bytes.Repeat([]byte{1}, 32), fp: k.fp}
	v, err := s.Write(evil, "OPENAI_API_KEY", nil, OpSet, "h", "", Body{Value: "attacker"})
	if err != nil {
		t.Fatal(err)
	}
	if err := k.Decrypt(&Version{Header: v.Header, Raw: v.Raw}); err == nil {
		t.Fatal("forged version accepted")
	}
}

func TestTamperedHeaderRejected(t *testing.T) {
	s, k, _ := newStore(t)
	v, err := s.Write(k, "A", nil, OpSet, "h1", "", Body{Value: "1"})
	if err != nil {
		t.Fatal(err)
	}
	bad := bytes.Replace(v.Raw, []byte(`"host":"h1"`), []byte(`"host":"h2"`), 1)
	if _, _, err := k.Open(bad); err == nil {
		t.Fatal("tampered header accepted")
	}
}

func TestMovedBodyRejected(t *testing.T) {
	s, k, _ := newStore(t)
	a, _ := s.Write(k, "A", nil, OpSet, "h", "", Body{Value: "secret-a"})
	b, _ := s.Write(k, "B", nil, OpSet, "h", "", Body{Value: "secret-b"})
	// Splice A's encrypted body under B's header.
	ra, _ := parseVersion(a.Raw)
	rb, _ := parseVersion(b.Raw)
	spliced := encodeVersion(rb.HeaderLine, rb.MAC, ra.Payload)
	if _, _, err := k.Open(spliced); err == nil {
		t.Fatal("body moved to another secret was accepted")
	}
}

func TestHeadsAndConflicts(t *testing.T) {
	s, k, _ := newStore(t)
	v1, _ := s.Write(k, "A", nil, OpSet, "h1", "", Body{Value: "1"})
	e := scan(t, s, k)["A"]
	if e.Conflict || e.Current.ID != v1.ID || e.Current.Body.Value != "1" {
		t.Fatalf("single version: %+v", e)
	}
	// Two machines both change A from v1.
	v2, _ := s.Write(k, "A", []string{v1.ID}, OpSet, "h1", "", Body{Value: "2"})
	v3, _ := s.Write(k, "A", []string{v1.ID}, OpSet, "h2", "", Body{Value: "3"})
	e = scan(t, s, k)["A"]
	if !e.Conflict || len(e.Heads) != 2 {
		t.Fatalf("expected conflict with 2 heads, got %+v", e.Heads)
	}
	if e.Current.ID != v3.ID {
		t.Fatal("current should be the newest head")
	}
	// Resolve by writing a version that replaces both heads.
	_, err := s.Write(k, "A", []string{v2.ID, v3.ID}, OpSet, "h1", "", *v2.Body)
	if err != nil {
		t.Fatal(err)
	}
	e = scan(t, s, k)["A"]
	if e.Conflict || e.Current.Body.Value != "2" {
		t.Fatalf("after resolve: conflict=%v value=%q", e.Conflict, e.Current.Body.Value)
	}
}

func TestSameChangeOnTwoMachinesIsNoConflict(t *testing.T) {
	s, k, _ := newStore(t)
	v1, _ := s.Write(k, "A", nil, OpSet, "h1", "", Body{Value: "1"})
	s.Write(k, "A", []string{v1.ID}, OpSet, "h1", "", Body{Value: "2", Status: "ACTIVE"})
	s.Write(k, "A", []string{v1.ID}, OpSet, "h2", "", Body{Value: "2", Status: "ACTIVE"})
	e := scan(t, s, k)["A"]
	if e.Conflict {
		t.Fatal("identical concurrent changes reported as a conflict")
	}
	// Two deletes agree too.
	v3, _ := s.Write(k, "B", nil, OpSet, "h1", "", Body{Value: "x"})
	s.Write(k, "B", []string{v3.ID}, OpDelete, "h1", "", Body{Note: "one"})
	s.Write(k, "B", []string{v3.ID}, OpDelete, "h2", "", Body{Note: "two"})
	e = scan(t, s, k)["B"]
	if e.Conflict || !e.Deleted() {
		t.Fatalf("concurrent deletes: conflict=%v deleted=%v", e.Conflict, e.Deleted())
	}
}

func TestDeleteVersusEditIsConflict(t *testing.T) {
	s, k, _ := newStore(t)
	v1, _ := s.Write(k, "A", nil, OpSet, "h1", "", Body{Value: "1"})
	s.Write(k, "A", []string{v1.ID}, OpDelete, "h1", "", Body{})
	s.Write(k, "A", []string{v1.ID}, OpSet, "h2", "", Body{Value: "2"})
	e := scan(t, s, k)["A"]
	if !e.Conflict || e.Deleted() {
		t.Fatal("delete on one machine and edit on another must be a conflict")
	}
}

func TestUnlockMethods(t *testing.T) {
	s, k, id := newStore(t)
	pass, err := age.NewScryptRecipient("correct horse")
	if err != nil {
		t.Fatal(err)
	}
	pass.SetWorkFactor(10)
	data, err := WrapIdentity(id, pass)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.AddUnlock("passphrase", data); err != nil {
		t.Fatal(err)
	}
	if err := s.AddUnlock("passphrase", data); err == nil {
		t.Fatal("duplicate label accepted")
	}
	ms, _ := s.UnlockMethods()
	if len(ms) != 1 || ms[0].Types[0] != "scrypt" {
		t.Fatalf("methods: %+v", ms)
	}
	sid, _ := age.NewScryptIdentity("correct horse")
	got, err := UnwrapIdentity(data, sid)
	if err != nil || got != id {
		t.Fatalf("unwrap: %v", err)
	}
	// Revoking removes the file while another way in remains.
	s.AddUnlock("backup", data)
	if err := s.RevokeUnlock(k, "backup"); err != nil {
		t.Fatal(err)
	}
	ms, _ = s.UnlockMethods()
	for _, m := range ms {
		if m.Label == "backup" && m.Path != "" {
			t.Fatalf("revoked file kept: %+v", m)
		}
	}
	// The last way in is never removed.
	if err := s.RevokeUnlock(k, "passphrase"); err != nil {
		t.Fatal(err)
	}
	ms, _ = s.UnlockMethods()
	for _, m := range ms {
		if m.Label == "passphrase" && m.Path == "" {
			t.Fatal("last unlock method removed")
		}
	}
	if err := s.AddUnlock("backup", data); err == nil {
		t.Fatal("revoked label reused")
	}
}

func TestForgedRevocationIgnored(t *testing.T) {
	s, k, id := newStore(t)
	pass, _ := age.NewScryptRecipient("x")
	pass.SetWorkFactor(10)
	data, _ := WrapIdentity(id, pass)
	s.AddUnlock("a", data)
	s.AddUnlock("b", data)
	// Anyone who can write to a synced folder can drop a marker.
	os.WriteFile(filepath.Join(s.Dir, "unlock", "a.revoked"), nil, 0o600)
	pruned, forged, err := s.PruneRevoked(k)
	if err != nil || len(pruned) != 0 || len(forged) != 1 {
		t.Fatalf("pruned %v forged %v err %v", pruned, forged, err)
	}
	if _, err := os.Stat(filepath.Join(s.Dir, "unlock", "a.age")); err != nil {
		t.Fatal("a forged marker removed an unlock method")
	}
	if _, err := os.Stat(filepath.Join(s.Dir, "unlock", "a.revoked")); !os.IsNotExist(err) {
		t.Fatal("forged marker kept")
	}
}

func TestScanReportsBadFiles(t *testing.T) {
	s, k, _ := newStore(t)
	v, _ := s.Write(k, "A", nil, OpSet, "h", "", Body{Value: "1"})
	// A file placed under the wrong name.
	os.MkdirAll(filepath.Join(s.Dir, "keys", "B"), 0o700)
	os.WriteFile(filepath.Join(s.Dir, "keys", "B", v.ID+".sec"), v.Raw, 0o600)
	// Junk that Syncthing or Finder might leave.
	os.WriteFile(filepath.Join(s.Dir, "keys", "A", ".DS_Store"), []byte("x"), 0o600)
	_, problems, err := s.Scan(nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(problems) != 1 || !strings.Contains(problems[0].Err, "location") {
		t.Fatalf("problems: %+v", problems)
	}
}
