package daemon

import (
	"fmt"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/ricwo/sec/internal/audit"
	"github.com/ricwo/sec/internal/proto"
	"github.com/ricwo/sec/internal/store"
)

type handler struct {
	needsCaller bool
	fn          func(s *Server, req *proto.Request, c *caller) *proto.Response
}

var handlers map[string]handler

func init() {
	handlers = map[string]handler{
		proto.OpStatus:    {false, (*Server).status},
		proto.OpUnlock:    {true, (*Server).handleUnlock},
		proto.OpLock:      {true, (*Server).handleLock},
		proto.OpList:      {true, (*Server).list},
		proto.OpGet:       {true, (*Server).values},
		proto.OpRun:       {true, (*Server).values},
		proto.OpEnv:       {true, (*Server).values},
		proto.OpAdd:       {true, (*Server).put},
		proto.OpEdit:      {true, (*Server).put},
		proto.OpRemove:    {true, (*Server).put},
		proto.OpHistory:   {true, (*Server).history},
		proto.OpConflicts: {true, (*Server).conflicts},
		proto.OpResolve:   {true, (*Server).resolve},
		proto.OpImport:    {true, (*Server).importEntries},
		proto.OpMatch:     {true, (*Server).match},
		proto.OpShutdown:  {true, (*Server).shutdown},
	}
}

// Statuses whose values are kept for the record but never handed out.
var refused = map[string]bool{"INACTIVE": true, "REVOKED": true, "EXPIRED": true}

// isRefused reports whether a status forbids handing the value out. Statuses
// are free text ("INACTIVE (401)", "revoked: leaked"); the first word decides.
func isRefused(status string) bool {
	f := strings.FieldsFunc(strings.ToUpper(status), func(r rune) bool {
		return !(r >= 'A' && r <= 'Z')
	})
	return len(f) > 0 && refused[f[0]]
}

const lockedMsg = "sec is locked. Unlock it in a terminal with `sec unlock` (an agent should ask its user to do this)"

func (s *Server) status(req *proto.Request, _ *caller) *proto.Response {
	st := &proto.Status{
		Locked: s.keys == nil, Store: s.storeDir, StoreID: s.st.Meta.ID, Recipient: s.st.Meta.Recipient,
		PID: os.Getpid(), Version: s.version, Host: s.host, Audit: s.dirs.AuditDB(), Hardened: s.hardened,
	}
	for name, e := range s.entries {
		if e.Conflict {
			st.Conflicts = append(st.Conflicts, name)
		}
		if !e.Deleted() {
			st.Secrets++
		}
	}
	sort.Strings(st.Conflicts)
	for _, p := range s.problems {
		st.Problems = append(st.Problems, p.Path+": "+p.Err)
	}
	if !s.unlockedAt.IsZero() {
		st.UnlockedAt = s.unlockedAt.UTC().Format(time.RFC3339)
	}
	if !s.expires.IsZero() {
		st.ExpiresAt = s.expires.UTC().Format(time.RFC3339)
	}
	return &proto.Response{OK: true, Status: st}
}

func (s *Server) handleUnlock(req *proto.Request, c *caller) *proto.Response {
	var ttl time.Duration
	if req.TTL != "" {
		d, err := time.ParseDuration(req.TTL)
		if err != nil || d <= 0 {
			return fail(proto.CodeError, "bad --ttl %q: use a positive duration such as 8h or 30m", req.TTL)
		}
		ttl = d
	}
	ev := c.event(proto.OpUnlock)
	if err := s.unlock(req.Identity, req.Method, ttl); err != nil {
		ev.Outcome, ev.Detail = audit.Denied, err.Error()
		s.record(req, []audit.Event{ev})
		return fail(proto.CodeError, "unlock: %v", err)
	}
	ev.Outcome = audit.OK
	if ttl > 0 {
		ev.Detail = "for " + ttl.String()
	}
	if req.Method != "" {
		ev.Detail = strings.TrimSpace("with " + req.Method + " " + ev.Detail)
	}
	s.redactExtra = []nameValue{{"store_key", req.Identity}}
	for _, v := range req.Redact {
		s.redactExtra = append(s.redactExtra, nameValue{"passphrase", v})
	}
	if err := s.record(req, []audit.Event{ev}); err != nil {
		s.lockLocked()
		return fail(proto.CodeError, "the audit log cannot be written, so sec stays locked: %v", err)
	}
	return &proto.Response{OK: true, Message: "unlocked"}
}

func (s *Server) handleLock(req *proto.Request, c *caller) *proto.Response {
	s.lockLocked()
	ev := c.event(proto.OpLock)
	ev.Outcome = audit.OK
	s.record(req, []audit.Event{ev})
	return &proto.Response{OK: true, Message: "locked"}
}

func (s *Server) shutdown(req *proto.Request, c *caller) *proto.Response {
	ev := c.event(proto.OpShutdown)
	ev.Outcome = audit.OK
	s.record(req, []audit.Event{ev})
	s.lockLocked()
	select {
	case <-s.stop:
	default:
		close(s.stop)
	}
	return &proto.Response{OK: true, Message: "daemon stopped"}
}

func (s *Server) live(name string) *store.Entry {
	e := s.entries[name]
	if e == nil || e.Deleted() {
		return nil
	}
	return e
}

// suggest lists names close to a missing one.
func (s *Server) suggest(name string) string {
	low := strings.ToLower(name)
	type cand struct {
		name string
		d    int
	}
	var cs []cand
	for n, e := range s.entries {
		if e.Deleted() {
			continue
		}
		l := strings.ToLower(n)
		d := distance(low, l)
		sameVendor := strings.SplitN(l, "_", 2)[0] == strings.SplitN(low, "_", 2)[0]
		if strings.Contains(l, low) || strings.Contains(low, l) {
			d = 0
		}
		if d*5 <= 2*max(len(low), len(l)) || sameVendor {
			cs = append(cs, cand{n, d})
		}
	}
	sort.Slice(cs, func(i, j int) bool { return cs[i].d < cs[j].d || cs[i].d == cs[j].d && cs[i].name < cs[j].name })
	var out []string
	for i := 0; i < len(cs) && i < 5; i++ {
		out = append(out, cs[i].name)
	}
	if len(out) == 0 {
		return ". Try: sec ls"
	}
	return ". Close: " + strings.Join(out, ", ")
}

func distance(a, b string) int {
	prev := make([]int, len(b)+1)
	for j := range prev {
		prev[j] = j
	}
	for i := 1; i <= len(a); i++ {
		cur := make([]int, len(b)+1)
		cur[0] = i
		for j := 1; j <= len(b); j++ {
			cost := 1
			if a[i-1] == b[j-1] {
				cost = 0
			}
			cur[j] = min(prev[j]+1, cur[j-1]+1, prev[j-1]+cost)
		}
		prev = cur
	}
	return prev[len(b)]
}

func (s *Server) list(req *proto.Request, c *caller) *proto.Response {
	ev := c.event(proto.OpList)
	ev.Outcome, ev.Detail = audit.OK, req.Pattern
	if s.keys == nil {
		ev.Outcome = audit.Locked
	}
	if err := s.record(req, []audit.Event{ev}); err != nil {
		return fail(proto.CodeError, "audit log unavailable: %v", err)
	}
	pat := strings.ToLower(req.Pattern)
	var items []proto.Item
	for name, e := range s.entries {
		if e.Deleted() {
			continue
		}
		it := proto.Item{Name: name, Conflict: e.Conflict, Updated: e.Current.Time.UTC().Format(time.RFC3339), Host: e.Current.Host, By: e.Current.By}
		if b := e.Current.Body; b != nil {
			it.Status, it.Section, it.Note = b.Status, b.Section, b.Note
		} else if s.keys == nil {
			it.Status = "(locked)"
		} else {
			it.Status = "(unreadable)"
		}
		hay := strings.ToLower(it.Name + " " + it.Section)
		if req.Long {
			hay += " " + strings.ToLower(it.Note)
		}
		if pat != "" && !strings.Contains(hay, pat) {
			continue
		}
		items = append(items, it)
	}
	sort.Slice(items, func(i, j int) bool { return items[i].Name < items[j].Name })
	resp := &proto.Response{OK: true, List: items}
	if s.keys == nil {
		resp.Warnings = append(resp.Warnings, "sec is locked: names only. Unlock with `sec unlock` to see statuses and notes")
	}
	return resp
}

// values hands out values for get, run and env. Either every requested secret is
// served or none is.
func (s *Server) values(req *proto.Request, c *caller) *proto.Response {
	if len(req.Specs) == 0 {
		return fail(proto.CodeError, "no secrets named")
	}
	if len(req.Specs) > 100 {
		return fail(proto.CodeError, "too many secrets in one request")
	}
	type want struct{ target, name string }
	var wants []want
	targets := map[string]bool{}
	for _, spec := range req.Specs {
		target, name, ok := strings.Cut(spec, "=")
		if !ok {
			name = target
		}
		if !store.ValidName(name) || !store.ValidName(target) {
			return fail(proto.CodeError, "%q is not a NAME or TARGET=NAME", spec)
		}
		if targets[target] {
			return fail(proto.CodeError, "%s is asked for twice", target)
		}
		targets[target] = true
		wants = append(wants, want{target, name})
	}
	if c.unknown {
		ev := c.event(req.Op)
		ev.Outcome, ev.Detail = audit.Denied, "the caller could not be inspected"
		s.record(req, []audit.Event{ev})
		return fail(proto.CodeError, "sec cannot identify the process asking (it exited, or hides from inspection), so nothing is handed out")
	}
	if s.keys == nil {
		var evs []audit.Event
		for _, w := range wants {
			ev := c.event(req.Op)
			ev.Key, ev.Outcome = w.name, audit.Locked
			evs = append(evs, ev)
		}
		s.record(req, evs)
		return fail(proto.CodeLocked, lockedMsg)
	}
	var (
		evs      []audit.Event
		out      []proto.KV
		warnings []string
		failure  *proto.Response
	)
	for _, w := range wants {
		ev := c.event(req.Op)
		ev.Key = w.name
		e := s.live(w.name)
		switch {
		case s.damaged(w.name) != "":
			ev.Outcome, ev.Detail = audit.Failed, "newest version unreadable"
			if failure == nil {
				failure = fail(proto.CodeError, "the newest version of %s cannot be read (damaged, or not written with this store's key): %s. `sec sync` with a machine that has a good copy repairs it; `sec status` lists problems", w.name, s.damaged(w.name))
			}
		case e == nil:
			ev.Outcome, ev.Detail = audit.NotFound, "no such secret"
			if failure == nil {
				failure = fail(proto.CodeNotFound, "%s not found%s", w.name, s.suggest(w.name))
			}
		case e.Current.Body == nil:
			ev.Outcome, ev.Detail = audit.Failed, "version could not be decrypted"
			if failure == nil {
				failure = fail(proto.CodeError, "%s could not be decrypted; see `sec status`", w.name)
			}
		case isRefused(e.Current.Body.Status):
			ev.Outcome, ev.Detail, ev.Version = audit.Denied, "status "+e.Current.Body.Status, e.Current.ID
			if failure == nil {
				failure = fail(proto.CodeRefused, "%s is %s, so sec will not hand it out. `sec history %s` shows what happened; `sec edit %s --status ACTIVE` re-enables it", w.name, e.Current.Body.Status, w.name, w.name)
			}
		default:
			if e.Conflict {
				warnings = append(warnings, fmt.Sprintf("%s was changed on two machines; using the newest version (from %s). Settle it with `sec resolve %s`", w.name, e.Current.Host, w.name))
			}
			if e.Current.Op == store.OpDelete {
				ev.Outcome = audit.NotFound
				if failure == nil {
					failure = fail(proto.CodeNotFound, "%s was deleted on %s but changed elsewhere; settle it with `sec resolve %s`", w.name, e.Current.Host, w.name)
				}
				break
			}
			ev.Outcome, ev.Version = audit.OK, e.Current.ID
			ev.ValueFP = s.keys.Fingerprint(e.Current.Body.Value)
			out = append(out, proto.KV{Target: w.target, Name: w.name, Value: e.Current.Body.Value})
		}
		evs = append(evs, ev)
	}
	if failure != nil {
		// Nothing is handed out, so the secrets that would have been are not
		// recorded as served.
		for i := range evs {
			if evs[i].Outcome == audit.OK {
				evs[i].Outcome, evs[i].Detail, evs[i].ValueFP = audit.Denied, "another secret in the request failed", ""
			}
		}
		s.record(req, evs)
		return failure
	}
	if err := s.record(req, evs); err != nil {
		return fail(proto.CodeError, "the audit log cannot be written, so no secrets are handed out: %v", err)
	}
	return &proto.Response{OK: true, Values: out, Warnings: warnings}
}

func (s *Server) put(req *proto.Request, c *caller) *proto.Response {
	if s.keys == nil {
		return fail(proto.CodeLocked, lockedMsg)
	}
	name := req.Name
	if !store.ValidName(name) {
		return fail(proto.CodeError, "%q is not a valid name: use letters, digits and _, starting with a letter or _", name)
	}
	if why := s.damaged(name); why != "" {
		return fail(proto.CodeError, "%s", why)
	}
	cur := s.entries[name]
	var parents []string
	if cur != nil {
		parents = cur.HeadIDs()
		if cur.Conflict && (req.Op != proto.OpAdd || req.Replace) {
			return fail(proto.CodeError, "%s was changed on two machines. Settle that first with `sec resolve %s`", name, name)
		}
	}
	exists := cur != nil && !cur.Deleted()
	var body store.Body
	op, auditOp := store.OpSet, req.Op
	switch req.Op {
	case proto.OpAdd:
		if req.Value == nil || *req.Value == "" {
			return fail(proto.CodeError, "empty value")
		}
		if other := s.caseTwin(name); other != "" {
			return fail(proto.CodeError, "%s differs from the existing %s only in case, which some filesystems cannot keep apart", name, other)
		}
		if exists && !req.Replace {
			return fail(proto.CodeError, "%s exists. Use --replace to change its value, or pick a new name such as %s__2", name, name)
		}
		body.Value = *req.Value
		if exists {
			if cur.Current.Body == nil {
				return fail(proto.CodeError, "%s cannot be read; see `sec status`", name)
			}
			body.Section, body.Note = cur.Current.Body.Section, cur.Current.Body.Note
			auditOp = "replace"
		} else {
			body.Section = strings.ToLower(strings.SplitN(name, "_", 2)[0])
		}
		body.Status = "ADDED"
	case proto.OpEdit:
		if !exists {
			return fail(proto.CodeNotFound, "%s not found%s", name, s.suggest(name))
		}
		if cur.Current.Body == nil {
			return fail(proto.CodeError, "%s cannot be read; see `sec status`", name)
		}
		body = *cur.Current.Body
	case proto.OpRemove:
		if !exists {
			return fail(proto.CodeNotFound, "%s not found%s", name, s.suggest(name))
		}
		op = store.OpDelete
	default:
		return fail(proto.CodeError, "bad op")
	}
	if req.Status != nil {
		body.Status = strings.ToUpper(strings.TrimSpace(*req.Status))
	}
	if req.Note != nil {
		body.Note = *req.Note
	}
	if req.Section != nil {
		body.Section = *req.Section
	}
	if req.Op == proto.OpEdit && body == *cur.Current.Body {
		return &proto.Response{OK: true, Message: "nothing changed"}
	}
	if op == store.OpDelete {
		body = store.Body{Note: body.Note}
	}
	v, err := s.st.Write(s.keys, name, parents, op, s.host, c.agent.Label(), body)
	if err != nil {
		return fail(proto.CodeError, "writing %s: %v", name, err)
	}
	ev := c.event(auditOp)
	ev.Key, ev.Version, ev.Outcome = name, v.ID, audit.OK
	if body.Value != "" {
		ev.ValueFP = s.keys.Fingerprint(body.Value)
	}
	if err := s.record(req, []audit.Event{ev}); err != nil {
		return fail(proto.CodeError, "%s was written but the audit log failed: %v", name, err)
	}
	s.refresh()
	msg := "added"
	if exists {
		msg = "updated"
	}
	return &proto.Response{OK: true, Version: v.ID, Message: msg}
}

// caseTwin returns an existing name (current or deleted) that equals name
// except for case. macOS filesystems usually treat the two as one directory.
func (s *Server) caseTwin(name string) string {
	for other := range s.entries {
		if other != name && strings.EqualFold(other, name) {
			return other
		}
	}
	return ""
}

func (s *Server) info(v *store.Version, heads map[string]bool) proto.VersionInfo {
	vi := proto.VersionInfo{
		ID: v.ID, Time: v.Time.UTC().Format(time.RFC3339), Host: v.Host, By: v.By, Op: v.Op,
		Parents: v.Parents, Head: heads[v.ID],
	}
	if v.Err != "" {
		vi.Status = "(unreadable)"
	}
	if b := v.Body; b != nil {
		vi.Status, vi.Note, vi.Section = b.Status, b.Note, b.Section
		if v.Op == store.OpSet && s.keys != nil {
			vi.ValueFP = s.keys.Fingerprint(b.Value)[:8]
			vi.Length = len(b.Value)
		}
	}
	return vi
}

func (s *Server) history(req *proto.Request, c *caller) *proto.Response {
	e := s.entries[req.Name]
	ev := c.event(proto.OpHistory)
	ev.Key, ev.Outcome = req.Name, audit.OK
	if e == nil {
		ev.Outcome = audit.NotFound
	}
	if err := s.record(req, []audit.Event{ev}); err != nil {
		return fail(proto.CodeError, "audit log unavailable: %v", err)
	}
	if e == nil {
		return fail(proto.CodeNotFound, "%s not found%s", req.Name, s.suggest(req.Name))
	}
	heads := map[string]bool{}
	for _, h := range e.Heads {
		heads[h.ID] = true
	}
	var out []proto.VersionInfo
	for _, v := range e.Versions {
		out = append(out, s.info(v, heads))
	}
	resp := &proto.Response{OK: true, History: out}
	if s.keys == nil {
		resp.Warnings = []string{"sec is locked: statuses, notes and value fingerprints are hidden"}
	}
	return resp
}

func (s *Server) conflictList() []proto.Conflict {
	var out []proto.Conflict
	for name, e := range s.entries {
		if !e.Conflict {
			continue
		}
		heads := map[string]bool{}
		for _, h := range e.Heads {
			heads[h.ID] = true
		}
		cf := proto.Conflict{Name: name}
		for _, h := range e.DistinctHeads() {
			cf.Heads = append(cf.Heads, s.info(h, heads))
		}
		out = append(out, cf)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

func (s *Server) conflicts(req *proto.Request, c *caller) *proto.Response {
	ev := c.event(proto.OpConflicts)
	ev.Outcome = audit.OK
	if err := s.record(req, []audit.Event{ev}); err != nil {
		return fail(proto.CodeError, "audit log unavailable: %v", err)
	}
	return &proto.Response{OK: true, Conflicts: s.conflictList()}
}

// resolve settles a conflict by writing a version that replaces every head. With
// Split, the other heads' values are kept under new names (NAME__2, …).
func (s *Server) resolve(req *proto.Request, c *caller) *proto.Response {
	if s.keys == nil {
		return fail(proto.CodeLocked, lockedMsg)
	}
	e := s.entries[req.Name]
	if e == nil {
		return fail(proto.CodeNotFound, "%s not found%s", req.Name, s.suggest(req.Name))
	}
	if !e.Conflict {
		return &proto.Response{OK: true, Message: req.Name + " has no conflict"}
	}
	distinct := e.DistinctHeads()
	if len(req.Heads) > 0 {
		now := map[string]bool{}
		for _, h := range distinct {
			now[h.ID] = true
		}
		same := len(req.Heads) == len(distinct)
		for _, id := range req.Heads {
			same = same && now[id]
		}
		if !same {
			return fail(proto.CodeError, "%s changed since its versions were shown (another change arrived). Look again with `sec conflicts`", req.Name)
		}
	}
	for _, h := range distinct {
		if h.Body == nil {
			return fail(proto.CodeError, "a version of %s cannot be read; see `sec status`", req.Name)
		}
	}
	keep := distinct[0]
	if req.Keep != "" && req.Keep != "newest" {
		keep = nil
		for _, h := range distinct {
			if len(req.Keep) >= 4 && strings.Contains(h.ID, req.Keep) {
				if keep != nil {
					return fail(proto.CodeError, "%q matches more than one version; give more of the id", req.Keep)
				}
				keep = h
			}
		}
		if keep == nil {
			return fail(proto.CodeError, "%q is not one of %s's conflicting versions (see `sec conflicts`)", req.Keep, req.Name)
		}
	}
	by := c.agent.Label()
	var evs []audit.Event
	var split []string
	if req.Split {
		taken := map[string]bool{}
		for n := range s.entries {
			taken[strings.ToLower(n)] = true
		}
		for _, h := range distinct {
			if h == keep || h.Op != store.OpSet || h.Body == nil {
				continue
			}
			n := 2
			for taken[strings.ToLower(fmt.Sprintf("%s__%d", req.Name, n))] {
				n++
			}
			newName := fmt.Sprintf("%s__%d", req.Name, n)
			taken[strings.ToLower(newName)] = true
			b := *h.Body
			b.Note = strings.TrimSpace(b.Note + fmt.Sprintf(" | kept from a conflict on %s (version %s, %s)", req.Name, h.ID[len(h.ID)-8:], h.Host))
			v, err := s.st.Write(s.keys, newName, nil, store.OpSet, s.host, by, b)
			if err != nil {
				return fail(proto.CodeError, "writing %s: %v", newName, err)
			}
			ev := c.event(proto.OpResolve)
			ev.Key, ev.Version, ev.Outcome, ev.Detail = newName, v.ID, audit.OK, "split from "+req.Name
			ev.ValueFP = s.keys.Fingerprint(b.Value)
			evs = append(evs, ev)
			split = append(split, newName)
		}
	}
	body := store.Body{}
	if keep.Body != nil {
		body = *keep.Body
	}
	v, err := s.st.Write(s.keys, req.Name, e.HeadIDs(), keep.Op, s.host, by, body)
	if err != nil {
		return fail(proto.CodeError, "writing %s: %v", req.Name, err)
	}
	ev := c.event(proto.OpResolve)
	ev.Key, ev.Version, ev.Outcome, ev.Detail = req.Name, v.ID, audit.OK, "kept "+keep.ID
	if keep.Op == store.OpSet {
		ev.ValueFP = s.keys.Fingerprint(body.Value)
	}
	evs = append(evs, ev)
	if err := s.record(req, evs); err != nil {
		return fail(proto.CodeError, "resolved, but the audit log failed: %v", err)
	}
	s.refresh()
	msg := fmt.Sprintf("%s: kept the version from %s", req.Name, keep.Host)
	if keep.Op == store.OpDelete {
		msg = fmt.Sprintf("%s: kept the deletion from %s", req.Name, keep.Host)
	}
	if len(split) > 0 {
		msg += "; the other value is now " + strings.Join(split, ", ")
	}
	return &proto.Response{OK: true, Version: v.ID, Message: msg}
}

func (s *Server) importEntries(req *proto.Request, c *caller) *proto.Response {
	if s.keys == nil {
		return fail(proto.CodeLocked, lockedMsg)
	}
	res := &proto.ImportResult{}
	var evs []audit.Event
	by := c.agent.Label()
	batch := map[string]string{}
	for _, in := range req.Entries {
		if !store.ValidName(in.Name) {
			return fail(proto.CodeError, "%q is not a valid name", in.Name)
		}
		if other := s.caseTwin(in.Name); other != "" {
			return fail(proto.CodeError, "%s differs from the existing %s only in case, which some filesystems cannot keep apart; rename one first", in.Name, other)
		}
		if other, ok := batch[strings.ToLower(in.Name)]; ok && other != in.Name {
			return fail(proto.CodeError, "%s and %s differ only in case, which some filesystems cannot keep apart; rename one first", other, in.Name)
		}
		batch[strings.ToLower(in.Name)] = in.Name
	}
	for _, in := range req.Entries {
		body := store.Body{Value: in.Value, Status: in.Status, Note: in.Note, Section: in.Section}
		if why := s.damaged(in.Name); why != "" {
			return fail(proto.CodeError, "%s", why)
		}
		e := s.entries[in.Name]
		var parents []string
		if e != nil {
			parents = e.HeadIDs()
			if !e.Deleted() && !e.Conflict && e.Current.Body != nil && *e.Current.Body == body {
				res.Same = append(res.Same, in.Name)
				continue
			}
			// Secrets that differ here, including ones deleted here, are left
			// alone: importing the same file again must not undo later changes.
			if !req.Replace {
				res.Differs = append(res.Differs, in.Name)
				continue
			}
		}
		if req.DryRun {
			if e != nil && !e.Deleted() {
				res.Updated = append(res.Updated, in.Name)
			} else {
				res.Added = append(res.Added, in.Name)
			}
			continue
		}
		v, err := s.st.Write(s.keys, in.Name, parents, store.OpSet, s.host, by, body)
		if err != nil {
			return fail(proto.CodeError, "writing %s: %v", in.Name, err)
		}
		if e != nil && !e.Deleted() {
			res.Updated = append(res.Updated, in.Name)
		} else {
			res.Added = append(res.Added, in.Name)
		}
		ev := c.event(proto.OpImport)
		ev.Key, ev.Version, ev.Outcome, ev.ValueFP = in.Name, v.ID, audit.OK, s.keys.Fingerprint(in.Value)
		evs = append(evs, ev)
	}
	if len(evs) > 0 {
		if err := s.record(req, evs); err != nil {
			return fail(proto.CodeError, "imported, but the audit log failed: %v", err)
		}
		s.refresh()
	}
	return &proto.Response{OK: true, Import: res}
}

// match finds the logged requests that handed out or stored a value, such as a
// key found where it should not be. Matching happens here, so no fingerprint
// leaves the daemon; it is slow on purpose and refuses short values, so it
// cannot be used to guess secrets.
func (s *Server) match(req *proto.Request, c *caller) *proto.Response {
	if s.keys == nil {
		return fail(proto.CodeLocked, lockedMsg)
	}
	if req.Value == nil || len(*req.Value) < 8 {
		return fail(proto.CodeError, "give the whole value (8 characters or more)")
	}
	if wait := time.Until(s.lastMatch.Add(time.Second)); wait > 0 {
		time.Sleep(wait)
	}
	s.lastMatch = time.Now()
	fp := s.keys.Fingerprint(*req.Value)
	evs, err := s.log.Query(audit.Filter{ValueFP: fp})
	if err != nil {
		return fail(proto.CodeError, "reading the audit log: %v", err)
	}
	var out []proto.Match
	keys := map[string]bool{}
	for _, e := range evs {
		out = append(out, proto.Match{Seq: e.Seq, Time: e.Time, Op: e.Op, Key: e.Key, Agent: e.Agent, Session: e.Session, Cwd: e.Cwd})
		keys[e.Key] = true
	}
	ev := c.event(proto.OpMatch)
	ev.Outcome, ev.ValueFP = audit.OK, fp
	var names []string
	for k := range keys {
		names = append(names, k)
	}
	sort.Strings(names)
	ev.Detail = fmt.Sprintf("%d matching requests", len(out))
	ev.Key = strings.Join(names, ",")
	if err := s.record(req, []audit.Event{ev}); err != nil {
		return fail(proto.CodeError, "audit log unavailable: %v", err)
	}
	return &proto.Response{OK: true, Matches: out}
}
