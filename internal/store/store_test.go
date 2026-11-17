package store

import (
	"bytes"
	"encoding/json"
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
	if err := s.AddUnlock("backup", data); err == nil {
		t.Fatal("revoked label reused")
	}
}

func TestRemovalMarkers(t *testing.T) {
	s, k, id := newStore(t)
	pass, _ := age.NewScryptRecipient("x")
	pass.SetWorkFactor(10)
	data, _ := WrapIdentity(id, pass)
	other, _ := WrapIdentity(id, pass) // same key, different file
	s.AddUnlock("a", data)
	s.AddUnlock("b", data)
	// A marker without the store key is ignored.
	os.WriteFile(filepath.Join(s.Dir, "unlock", "a.revoked"), nil, 0o600)
	if pruned, err := s.PruneRevoked(k, ""); err != nil || len(pruned) != 0 {
		t.Fatalf("forged marker pruned %v (%v)", pruned, err)
	}
	// A real marker for another file with the same label is ignored too.
	os.WriteFile(filepath.Join(s.Dir, "unlock", "a.revoked"), k.RevocationMarker("a", other), 0o600)
	if pruned, _ := s.PruneRevoked(k, ""); len(pruned) != 0 {
		t.Fatal("a marker for a different file pruned this one")
	}
	// The right marker prunes, except for the method in use.
	os.WriteFile(filepath.Join(s.Dir, "unlock", "a.revoked"), k.RevocationMarker("a", data), 0o600)
	if pruned, _ := s.PruneRevoked(k, "a"); len(pruned) != 0 {
		t.Fatal("pruned the method this machine unlocked with")
	}
	if pruned, _ := s.PruneRevoked(k, "b"); len(pruned) != 1 {
		t.Fatal("a valid marker did not prune")
	}
}

func TestPinWins(t *testing.T) {
	s, k, id := newStore(t)
	pin := filepath.Join(t.TempDir(), "store.json")
	st, warning, err := OpenPinned(s.Dir, pin)
	if err != nil || warning != "" || st.Meta.ID != s.Meta.ID {
		t.Fatalf("first use: %v %q", err, warning)
	}
	// Someone rewrites sec.json to point at their own key.
	_, evil, _ := GenerateIdentity()
	m := *s.Meta
	m.Recipient = evil
	b, _ := json.Marshal(m)
	os.WriteFile(filepath.Join(s.Dir, "sec.json"), b, 0o600)
	st, warning, err = OpenPinned(s.Dir, pin)
	if err != nil || warning == "" || st.Meta.Recipient != s.Meta.Recipient {
		t.Fatalf("pin did not win: %v %q", err, warning)
	}
	if _, err := NewKeys(st.Meta, id); err != nil {
		t.Fatal("the real key no longer unlocks")
	}
	_ = k
}

func TestPaddingHidesLength(t *testing.T) {
	s, k, _ := newStore(t)
	a, _ := s.Write(k, "A", nil, OpSet, "h", "", Body{Value: "short"})
	b, _ := s.Write(k, "B", nil, OpSet, "h", "", Body{Value: strings.Repeat("x", 100)})
	ra, _ := parseVersion(a.Raw)
	rb, _ := parseVersion(b.Raw)
	if len(ra.Payload) != len(rb.Payload) {
		t.Fatalf("encrypted sizes differ: %d vs %d", len(ra.Payload), len(rb.Payload))
	}
	h, body, err := k.Open(a.Raw)
	if err != nil || body.Pad != "" || body.Value != "short" || h.Name != "A" {
		t.Fatalf("open: %v %+v", err, body)
	}
}

func TestPayloadDamageDetectedWithoutKey(t *testing.T) {
	s, k, _ := newStore(t)
	v, _ := s.Write(k, "A", nil, OpSet, "h", "", Body{Value: "x"})
	bad := append([]byte{}, v.Raw...)
	bad[len(bad)-40] ^= 1
	if _, err := ParseVersion(filepath.ToSlash(filepath.Join("keys", "A", v.ID+".sec")), bad); err == nil {
		t.Fatal("payload damage not noticed")
	}
}

func TestHeaderTextValidated(t *testing.T) {
	s, k, _ := newStore(t)
	if _, err := s.Write(k, "A", nil, OpSet, "evil\x1b]0;x\x07", "", Body{Value: "x"}); err == nil {
		t.Fatal("control characters in host accepted")
	}
}

func TestIdenticalTwinsDoNotReturn(t *testing.T) {
	s, k, _ := newStore(t)
	v1, _ := s.Write(k, "X", nil, OpSet, "a", "", Body{Value: "0"})
	// A and B make the same change; C later builds on A's copy.
	ta, _ := s.Write(k, "X", []string{v1.ID}, OpSet, "a", "", Body{Value: "1"})
	s.Write(k, "X", []string{v1.ID}, OpSet, "b", "", Body{Value: "1"})
	s.Write(k, "X", []string{ta.ID}, OpSet, "c", "", Body{Value: "2"})
	e := scan(t, s, k)["X"]
	if e.Conflict || e.Current.Body.Value != "2" {
		t.Fatalf("twin came back: conflict=%v value=%q", e.Conflict, e.Current.Body.Value)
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
