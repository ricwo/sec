package syncer

import (
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ricwo/sec/internal/store"
)

type pair struct {
	a, b *store.Store
	k    *store.Keys
}

// newPair makes two copies of one store, as on two machines.
func newPair(t *testing.T) pair {
	t.Helper()
	id, rcp, err := store.GenerateIdentity()
	if err != nil {
		t.Fatal(err)
	}
	a, err := store.Create(filepath.Join(t.TempDir(), "a"), rcp)
	if err != nil {
		t.Fatal(err)
	}
	k, err := store.NewKeys(a.Meta, id)
	if err != nil {
		t.Fatal(err)
	}
	if err := a.AddUnlock("passphrase", []byte("-----BEGIN AGE ENCRYPTED FILE-----\nx\n-----END AGE ENCRYPTED FILE-----\n")); err != nil {
		t.Fatal(err)
	}
	bdir := filepath.Join(t.TempDir(), "b")
	s := session(t, a.Dir, bdir)
	if _, err := s.Exchange(false, true); err != nil {
		t.Fatal(err)
	}
	s.Close()
	b, err := store.Open(bdir)
	if err != nil {
		t.Fatal(err)
	}
	return pair{a, b, k}
}

func session(t *testing.T, local, remote string) *Session {
	t.Helper()
	cr, sw := io.Pipe()
	sr, cw := io.Pipe()
	go func() {
		err := Serve(remote, "remote", "m-remote", sr, sw)
		sw.CloseWithError(err)
	}()
	s, err := Open(local, "local", "m-local", cr, cw, cw)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func entries(t *testing.T, s *store.Store) map[string]*store.Entry {
	t.Helper()
	vs, problems, err := s.Scan(nil)
	if err != nil || len(problems) > 0 {
		t.Fatalf("scan: %v %v", err, problems)
	}
	return store.BuildAll(vs)
}

func TestCloneCopiesEverything(t *testing.T) {
	p := newPair(t)
	if p.b.Meta.ID != p.a.Meta.ID {
		t.Fatal("clone has a different store id")
	}
	ia, _ := Inventory(p.a.Dir)
	ib, _ := Inventory(p.b.Dir)
	if len(ia) != len(ib) || len(ia) != 2 {
		t.Fatalf("inventories differ: %v %v", ia, ib)
	}
}

func TestUnionAndConflict(t *testing.T) {
	p := newPair(t)
	v1, _ := p.a.Write(p.k, "SHARED", nil, store.OpSet, "a", "", store.Body{Value: "1"})
	s := session(t, p.a.Dir, p.b.Dir)
	if _, err := s.Exchange(false, false); err != nil {
		t.Fatal(err)
	}
	s.Close()
	// Both sides change SHARED, and each adds its own secret.
	p.a.Write(p.k, "SHARED", []string{v1.ID}, store.OpSet, "a", "", store.Body{Value: "from a"})
	p.b.Write(p.k, "SHARED", []string{v1.ID}, store.OpSet, "b", "", store.Body{Value: "from b"})
	p.a.Write(p.k, "ONLY_A", nil, store.OpSet, "a", "", store.Body{Value: "x"})
	p.b.Write(p.k, "ONLY_B", nil, store.OpSet, "b", "", store.Body{Value: "y"})

	before, _, _ := p.a.Scan(nil)
	s = session(t, p.a.Dir, p.b.Dir)
	remoteBefore := map[string]string{}
	for k, v := range s.RemoteFiles {
		remoteBefore[k] = v
	}
	r, err := s.Exchange(false, false)
	if err != nil {
		t.Fatal(err)
	}
	s.Close()
	rep := Classify(before, remoteBefore, r)
	if got := changes(rep.In); got != "ONLY_B:added" {
		t.Fatalf("in: %s", got)
	}
	if got := changes(rep.Out); got != "ONLY_A:added" {
		t.Fatalf("out: %s", got)
	}
	if strings.Join(rep.NewConflicts, ",") != "SHARED" || rep.Secrets != 3 {
		t.Fatalf("conflicts %v, secrets %d", rep.NewConflicts, rep.Secrets)
	}
	// Both sides now hold the same files.
	ia, _ := Inventory(p.a.Dir)
	ib, _ := Inventory(p.b.Dir)
	if len(ia) != len(ib) {
		t.Fatalf("not in sync: %d vs %d files", len(ia), len(ib))
	}
	if e := entries(t, p.b)["SHARED"]; !e.Conflict {
		t.Fatal("the other side should see the conflict too")
	}
}

func TestDeletePropagates(t *testing.T) {
	p := newPair(t)
	v1, _ := p.a.Write(p.k, "GONE", nil, store.OpSet, "a", "", store.Body{Value: "1"})
	s := session(t, p.a.Dir, p.b.Dir)
	s.Exchange(false, false)
	s.Close()
	p.a.Write(p.k, "GONE", []string{v1.ID}, store.OpDelete, "a", "", store.Body{})
	before, _, _ := p.b.Scan(nil)
	s = session(t, p.b.Dir, p.a.Dir)
	remoteBefore := map[string]string{}
	for k, v := range s.RemoteFiles {
		remoteBefore[k] = v
	}
	r, _ := s.Exchange(false, false)
	s.Close()
	if got := changes(Classify(before, remoteBefore, r).In); got != "GONE:removed" {
		t.Fatalf("in: %s", got)
	}
	if !entries(t, p.b)["GONE"].Deleted() {
		t.Fatal("deletion did not arrive")
	}
}

func TestDryRunWritesNothing(t *testing.T) {
	p := newPair(t)
	p.b.Write(p.k, "NEW", nil, store.OpSet, "b", "", store.Body{Value: "1"})
	s := session(t, p.a.Dir, p.b.Dir)
	r, err := s.Exchange(true, false)
	if err != nil {
		t.Fatal(err)
	}
	s.Close()
	if len(r.Received) != 1 {
		t.Fatalf("dry run should still report incoming versions: %v", r.Received)
	}
	if _, ok := entries(t, p.a)["NEW"]; ok {
		t.Fatal("dry run wrote a file")
	}
}

func TestRefusesForeignStoreAndBadPaths(t *testing.T) {
	p := newPair(t)
	_, rcp, _ := store.GenerateIdentity()
	other, _ := store.Create(filepath.Join(t.TempDir(), "other"), rcp)
	cr, sw := io.Pipe()
	sr, cw := io.Pipe()
	go func() { sw.CloseWithError(Serve(other.Dir, "remote", "m-remote", sr, sw)) }()
	if _, err := Open(p.a.Dir, "local", "m-local", cr, cw, cw); err == nil || !strings.Contains(err.Error(), "different store") {
		t.Fatalf("foreign store accepted: %v", err)
	}
	for _, bad := range []string{"../x", "keys/A/../../x.sec", "keys/A/notanid.sec", "unlock/UPPER.age", "keys/A B/0.sec", "/etc/passwd"} {
		if ValidPath(bad) {
			t.Errorf("%q accepted", bad)
		}
	}
	if _, err := accept(p.a.Dir, File{Path: "../evil", Data: []byte("x"), Sum: sum([]byte("x"))}); err == nil {
		t.Fatal("path escape accepted")
	}
	big := make([]byte, store.MaxFileSize+1)
	if _, err := accept(p.a.Dir, File{Path: "unlock/big.age", Data: big, Sum: sum(big)}); err == nil {
		t.Fatal("oversized file accepted")
	}
}

func TestIntactCopyIsNotOverwritten(t *testing.T) {
	p := newPair(t)
	v, _ := p.a.Write(p.k, "A", nil, store.OpSet, "a", "", store.Body{Value: "1"})
	rel := filepath.ToSlash(filepath.Join("keys", "A", v.ID+".sec"))
	// b holds a different, well-formed file at the same path.
	other := strings.Replace(string(v.Raw), `"host":"a"`, `"host":"b"`, 1)
	os.MkdirAll(filepath.Join(p.b.Dir, "keys", "A"), 0o700)
	os.WriteFile(filepath.Join(p.b.Dir, filepath.FromSlash(rel)), []byte(other), 0o600)
	s := session(t, p.a.Dir, p.b.Dir)
	r, err := s.Exchange(false, false)
	if err != nil {
		t.Fatal(err)
	}
	s.Close()
	if len(r.Mismatch) != 1 || r.Mismatch[0] != rel {
		t.Fatalf("mismatch not reported: %+v", r)
	}
	got, _ := os.ReadFile(filepath.Join(p.a.Dir, filepath.FromSlash(rel)))
	if string(got) != string(v.Raw) {
		t.Fatal("intact copy overwritten")
	}
}

func TestDamagedCopyIsRepaired(t *testing.T) {
	p := newPair(t)
	v, _ := p.a.Write(p.k, "A", nil, store.OpSet, "a", "", store.Body{Value: "1"})
	s := session(t, p.a.Dir, p.b.Dir)
	s.Exchange(false, false)
	s.Close()
	path := filepath.Join(p.a.Dir, "keys", "A", v.ID+".sec")
	os.WriteFile(path, v.Raw[:20], 0o600) // truncated
	s = session(t, p.a.Dir, p.b.Dir)
	r, err := s.Exchange(false, false)
	if err != nil {
		t.Fatal(err)
	}
	s.Close()
	if len(r.Repaired) != 1 || !strings.HasPrefix(r.Repaired[0], "here: ") {
		t.Fatalf("not repaired: %+v", r)
	}
	if got, _ := os.ReadFile(path); string(got) != string(v.Raw) {
		t.Fatal("damaged copy kept")
	}
	if len(r.Received) != 0 || len(r.Sent) != 0 {
		t.Fatalf("a repair is not a change: %+v", r)
	}
	// The damaged side being the server works too.
	os.WriteFile(filepath.Join(p.b.Dir, "keys", "A", v.ID+".sec"), []byte("junk"), 0o600)
	s = session(t, p.a.Dir, p.b.Dir)
	r, _ = s.Exchange(false, false)
	s.Close()
	if len(r.Repaired) != 1 || !strings.HasPrefix(r.Repaired[0], "there: ") {
		t.Fatalf("remote not repaired: %+v", r)
	}
}

func TestDryRunReportsOutgoing(t *testing.T) {
	p := newPair(t)
	p.a.Write(p.k, "MINE", nil, store.OpSet, "a", "", store.Body{Value: "1"})
	s := session(t, p.a.Dir, p.b.Dir)
	r, err := s.Exchange(true, false)
	if err != nil {
		t.Fatal(err)
	}
	s.Close()
	if len(r.Sent) != 1 {
		t.Fatalf("dry run should list what it would send: %+v", r.Sent)
	}
	if _, ok := entries(t, p.b)["MINE"]; ok {
		t.Fatal("dry run sent a file")
	}
}

func TestSyncNeverDeletes(t *testing.T) {
	p := newPair(t)
	// A forged revocation marker in the other copy, as anyone with write
	// access to a backup folder could leave.
	os.WriteFile(filepath.Join(p.b.Dir, "unlock", "passphrase.revoked"), nil, 0o600)
	s := session(t, p.a.Dir, p.b.Dir)
	if _, err := s.Exchange(false, false); err != nil {
		t.Fatal(err)
	}
	s.Close()
	for _, dir := range []string{p.a.Dir, p.b.Dir} {
		if _, err := os.Stat(filepath.Join(dir, "unlock", "passphrase.age")); err != nil {
			t.Fatalf("sync deleted an unlock file in %s", dir)
		}
	}
	// With the store key, the forged marker is recognised and ignored.
	if pruned, _ := p.a.PruneRevoked(p.k, ""); len(pruned) != 0 {
		t.Fatal("forged marker pruned an unlock file")
	}
}

func changes(cs []Change) string {
	var out []string
	for _, c := range cs {
		out = append(out, c.Name+":"+c.Kind)
	}
	return strings.Join(out, ",")
}
