package daemon

import (
	"bufio"
	"fmt"
	"os"
	"sort"
	"strings"

	"github.com/ricwo/sec/internal/store"
)

// seenLog records every version this machine has verified, in the state
// directory (never synced). A version that later goes missing, or stops
// verifying, is then noticed: without the record, deleting the newest version
// file would quietly roll a secret back to its previous value.
type seenLog struct {
	path string
	ids  map[string]string // version id → secret name
}

func loadSeen(path string) *seenLog {
	l := &seenLog{path: path, ids: map[string]string{}}
	f, err := os.Open(path)
	if err != nil {
		return l
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		id, name, ok := strings.Cut(sc.Text(), " ")
		if ok && store.ValidID(id) && store.ValidName(name) {
			l.ids[id] = name
		}
	}
	return l
}

// add records versions not seen before.
func (l *seenLog) add(vs []*store.Version) error {
	var lines []string
	for _, v := range vs {
		if _, ok := l.ids[v.ID]; !ok {
			lines = append(lines, v.ID+" "+v.Name)
		}
	}
	if len(lines) == 0 {
		return nil
	}
	sort.Strings(lines)
	f, err := os.OpenFile(l.path, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	if _, err := fmt.Fprintln(f, strings.Join(lines, "\n")); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	for _, v := range vs {
		l.ids[v.ID] = v.Name
	}
	return nil
}

// missing lists, per secret, the versions seen before that are not among
// present.
func (l *seenLog) missing(present map[string]bool) map[string][]string {
	out := map[string][]string{}
	for id, name := range l.ids {
		if !present[id] {
			out[name] = append(out[name], id)
		}
	}
	return out
}
