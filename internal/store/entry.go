package store

import (
	"sort"
	"strings"
)

// Entry is the state of one secret, computed from its versions.
type Entry struct {
	Name     string
	Versions []*Version // oldest first
	// Heads are the versions no other version replaces, newest first. One head is
	// the normal case; several heads that disagree are a conflict.
	Heads []*Version
	// Current is the version reads use: the newest head.
	Current *Version
	// Conflict is set when the heads disagree.
	Conflict bool
}

// Deleted reports whether the secret is deleted (and not in conflict).
func (e *Entry) Deleted() bool { return !e.Conflict && e.Current.Op == OpDelete }

// HeadIDs returns the ids of the heads, for use as parents of a new version.
func (e *Entry) HeadIDs() []string {
	ids := make([]string, len(e.Heads))
	for i, h := range e.Heads {
		ids[i] = h.ID
	}
	return ids
}

// DistinctHeads returns one head per distinct outcome, newest first. Heads that
// hold the same body, or that all delete the secret, count once.
func (e *Entry) DistinctHeads() []*Version {
	seen := map[string]bool{}
	var out []*Version
	for _, h := range e.Heads {
		k := outcome(h)
		if !seen[k] {
			seen[k] = true
			out = append(out, h)
		}
	}
	return out
}

func twinKey(v *Version) string {
	ps := append([]string{}, v.Parents...)
	sort.Strings(ps)
	return strings.Join(ps, ",") + "|" + outcome(v)
}

func outcome(v *Version) string {
	if v.Op == OpDelete {
		return "delete"
	}
	return "set:" + v.Header.Body
}

func newer(a, b *Version) bool {
	if !a.Time.Equal(b.Time) {
		return a.Time.After(b.Time)
	}
	return a.ID > b.ID
}

// Build computes the entry for one secret from its versions.
func Build(name string, versions []*Version) *Entry {
	vs := append([]*Version{}, versions...)
	sort.Slice(vs, func(i, j int) bool { return newer(vs[j], vs[i]) })
	replaced := map[string]bool{}
	for _, v := range vs {
		for _, p := range v.Parents {
			replaced[p] = true
		}
	}
	// The same change made on two machines (same parents, same outcome) is one
	// change: replacing either copy replaces both, so the other cannot come back
	// later as a conflict.
	twins := map[string][]string{}
	for _, v := range vs {
		k := twinKey(v)
		twins[k] = append(twins[k], v.ID)
	}
	for _, ids := range twins {
		gone := false
		for _, id := range ids {
			gone = gone || replaced[id]
		}
		if gone {
			for _, id := range ids {
				replaced[id] = true
			}
		}
	}
	var heads []*Version
	for _, v := range vs {
		if !replaced[v.ID] {
			heads = append(heads, v)
		}
	}
	if len(heads) == 0 && len(vs) > 0 {
		// Only possible with a cycle in the parents, which sec never writes.
		heads = append(heads, vs...)
	}
	sort.Slice(heads, func(i, j int) bool { return newer(heads[i], heads[j]) })
	e := &Entry{Name: name, Versions: vs, Heads: heads}
	if len(heads) > 0 {
		e.Current = heads[0]
	}
	e.Conflict = len(e.DistinctHeads()) > 1
	return e
}

// BuildAll computes entries for every secret.
func BuildAll(byName map[string][]*Version) map[string]*Entry {
	out := make(map[string]*Entry, len(byName))
	for n, vs := range byName {
		if len(vs) > 0 {
			out[n] = Build(n, vs)
		}
	}
	return out
}
