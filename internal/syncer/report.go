package syncer

import (
	"path"
	"sort"
	"strings"

	"github.com/ricwo/sec/internal/store"
)

// Change is one secret a sync changed on one side.
type Change struct {
	Name string
	Kind string // added, updated, removed
}

// Report describes a sync round in terms of secrets rather than files.
type Report struct {
	In, Out      []Change // changes arriving here, and changes sent there
	UnlocksIn    []string // unlock methods received
	UnlocksOut   []string // unlock methods sent
	Conflicts    []string // every secret in conflict after the round
	NewConflicts []string // conflicts this round created
	Secrets      int      // secrets after the round
	After        map[string]*store.Entry
}

// Classify builds a report. before holds the local versions before the round
// (headers are enough), and remoteFiles the paths the other side had before it.
func Classify(before map[string][]*store.Version, remoteFiles map[string]string, r *Round) *Report {
	merged := map[string][]*store.Version{}
	seen := map[string]bool{}
	for n, vs := range before {
		for _, v := range vs {
			merged[n] = append(merged[n], v)
			seen[v.ID] = true
		}
	}
	inNames := map[string]bool{}
	for _, v := range r.Received {
		inNames[v.Name] = true
		if !seen[v.ID] {
			merged[v.Name] = append(merged[v.Name], v)
			seen[v.ID] = true
		}
	}
	outNames := map[string]bool{}
	for _, p := range r.Sent {
		if strings.HasPrefix(p, "keys/") {
			outNames[strings.Split(p, "/")[1]] = true
		}
	}
	remoteHad := map[string]bool{}
	for p := range remoteFiles {
		if strings.HasPrefix(p, "keys/") && !contains(r.Sent, p) {
			remoteHad[strings.Split(p, "/")[1]] = true
		}
	}
	beforeEntries := store.BuildAll(before)
	after := store.BuildAll(merged)
	rep := &Report{After: after}
	for n, e := range after {
		if !e.Deleted() {
			rep.Secrets++
		}
		if e.Conflict {
			rep.Conflicts = append(rep.Conflicts, n)
			if b := beforeEntries[n]; b == nil || !b.Conflict {
				rep.NewConflicts = append(rep.NewConflicts, n)
			}
		}
	}
	kind := func(existed bool, e *store.Entry) string {
		switch {
		case e == nil:
			return ""
		case e.Conflict:
			return ""
		case e.Deleted() && existed:
			return "removed"
		case e.Deleted():
			return ""
		case existed:
			return "updated"
		}
		return "added"
	}
	for n := range inNames {
		b, a := beforeEntries[n], after[n]
		if b != nil && a != nil && !b.Conflict && !a.Conflict && outcome(b.Current) == outcome(a.Current) {
			continue // the same value arrived from elsewhere: nothing changed here
		}
		if k := kind(b != nil && !b.Deleted(), a); k != "" {
			rep.In = append(rep.In, Change{n, k})
		}
	}
	for n := range outNames {
		if k := kind(remoteHad[n], after[n]); k != "" {
			rep.Out = append(rep.Out, Change{n, k})
		}
	}
	for _, p := range r.Unlocks {
		rep.UnlocksIn = append(rep.UnlocksIn, label(p))
	}
	for _, p := range r.Sent {
		if strings.HasPrefix(p, "unlock/") {
			rep.UnlocksOut = append(rep.UnlocksOut, label(p))
		}
	}
	for _, l := range [][]Change{rep.In, rep.Out} {
		sort.Slice(l, func(i, j int) bool { return l[i].Name < l[j].Name })
	}
	sort.Strings(rep.Conflicts)
	sort.Strings(rep.NewConflicts)
	return rep
}

func label(p string) string {
	b := path.Base(p)
	if strings.HasSuffix(b, ".revoked") {
		return strings.TrimSuffix(b, ".revoked") + " (removed)"
	}
	return strings.TrimSuffix(b, ".age")
}

func contains(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}

func outcome(v *store.Version) string {
	if v == nil {
		return ""
	}
	if v.Op == store.OpDelete {
		return "delete"
	}
	return "set:" + v.Header.Body
}
