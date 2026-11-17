package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/ricwo/sec/internal/client"
	"github.com/ricwo/sec/internal/paths"
	"github.com/ricwo/sec/internal/proto"
	"github.com/ricwo/sec/internal/store"
	"github.com/ricwo/sec/internal/syncer"
)

type syncOpts struct {
	dryRun    bool
	init      bool
	clone     bool // creating this machine's store from the target
	take      string
	remoteSec string
}

func cmdSync(d paths.Dirs, args []string) error {
	p, err := parseArgs(args, flag{long: "dry-run", short: "n"}, flag{long: "take", value: true}, flag{long: "init"},
		flag{long: "serve"}, flag{long: "remote-sec", value: true}, flag{long: "force"})
	if err != nil {
		return err
	}
	if p.has("serve") {
		return syncer.Serve(d.Store, hostname(), machineID(d), os.Stdin, os.Stdout)
	}
	if p.has("force") {
		return errors.New("--force is gone: sync never overwrites anything, so there is nothing to force. Changes made on both machines show up as conflicts to settle")
	}
	o := syncOpts{dryRun: p.has("dry-run"), init: p.has("init"), remoteSec: strOr(p.str("remote-sec"), os.Getenv("SEC_REMOTE_SEC"))}
	if t := p.str("take"); t != nil {
		if *t != "local" && *t != "remote" {
			return errors.New("--take is local or remote")
		}
		o.take = *t
	}
	targets := p.pos
	if len(targets) == 0 {
		targets = loadRemotes(d).names()
		if len(targets) == 0 {
			return errors.New("no machine to sync with yet. Run `sec sync HOST` once (an ssh host with sec installed), or `sec sync DIR` for a directory")
		}
	}
	if !store.Exists(d.Store) {
		return fmt.Errorf("no store here yet. Copy one with `sec init --from %s`", targets[0])
	}
	code := 0
	for i, t := range targets {
		if i > 0 {
			say("")
		}
		err := syncTarget(d, t, o)
		var ee *exitError
		switch {
		case err == nil:
		case errors.As(err, &ee) && ee.msg == "":
			code = max(code, ee.code)
		default:
			say("%s %s: %s", red("✗"), sanitize(t), sanitize(err.Error()))
			code = max(code, 1)
		}
	}
	if code != 0 {
		return &exitError{code: code}
	}
	return nil
}

// Exit code of a sync that worked but left conflicts to settle.
const codeConflicts = 4

// machineID is a random id for this machine, kept in its state directory, so a
// sync can tell when it reached this same machine under another name.
func machineID(d paths.Dirs) string {
	if b, err := os.ReadFile(d.MachineIDFile()); err == nil && len(strings.TrimSpace(string(b))) == 32 {
		return strings.TrimSpace(string(b))
	}
	id := strings.ReplaceAll(store.NewID(), "-", "")
	if os.MkdirAll(d.State, 0o700) == nil {
		store.WriteFileAtomic(d.MachineIDFile(), []byte(id+"\n"))
	}
	return id
}

func isDirTarget(t string) bool {
	return strings.ContainsRune(t, '/') || strings.HasPrefix(t, ".") || strings.HasPrefix(t, "~")
}

// remoteCommand is the shell command that runs sec on another machine. ssh runs
// it without a login shell, so ~/.local/bin and Homebrew may not be on PATH;
// look there too.
func remoteCommand(secPath string, args ...string) string {
	quoted := make([]string, len(args))
	for i, a := range args {
		quoted[i] = shellQuote(a)
	}
	if secPath != "" {
		return shellQuote(secPath) + " " + strings.Join(quoted, " ")
	}
	return `sh -c 'for s in sec "$HOME/.local/bin/sec" /opt/homebrew/bin/sec /usr/local/bin/sec "$HOME/go/bin/sec"; do command -v "$s" >/dev/null 2>&1 && exec "$s" "$@"; done; echo "sec is not installed on $(hostname)" >&2; exit 127' sec ` + strings.Join(quoted, " ")
}

// connect opens a sync session with a target: an ssh host or a directory.
func connect(d paths.Dirs, target string, o syncOpts) (*syncer.Session, func() error, error) {
	if isDirTarget(target) {
		dir := target
		if strings.HasPrefix(dir, "~/") {
			home, _ := os.UserHomeDir()
			dir = filepath.Join(home, dir[2:])
		}
		dir, err := filepath.Abs(dir)
		if err != nil {
			return nil, nil, err
		}
		if resolved, _ := filepath.EvalSymlinks(dir); resolved == mustResolve(d.Store) {
			return nil, nil, errors.New("that is this machine's own store")
		}
		cr, sw := io.Pipe()
		sr, cw := io.Pipe()
		done := make(chan error, 1)
		go func() {
			err := syncer.Serve(dir, dir, "", sr, sw)
			// Close both ends, so the client side never blocks on a server
			// that has stopped.
			sw.CloseWithError(err)
			sr.CloseWithError(err)
			done <- err
		}()
		sess, err := syncer.Open(d.Store, hostname(), machineID(d), cr, cw, cw)
		if err != nil {
			return nil, nil, err
		}
		return sess, func() error { return <-done }, nil
	}
	if strings.EqualFold(strings.Split(target, ".")[0], hostname()) {
		return nil, nil, errors.New("that is this machine")
	}
	cmd := exec.Command("ssh", target, remoteCommand(o.remoteSec, "sync", "--serve"))
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	in, err := cmd.StdinPipe()
	if err != nil {
		return nil, nil, err
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		return nil, nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, nil, err
	}
	sess, err := syncer.Open(d.Store, hostname(), machineID(d), out, in, in)
	if err != nil {
		in.Close()
		cmd.Wait()
		msg := strings.TrimSpace(stderr.String())
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || strings.Contains(err.Error(), "invalid character") {
			if msg == "" {
				msg = "no answer"
			}
			return nil, nil, fmt.Errorf("%s did not answer the sync protocol. Is this sec installed there? It said: %s", target, msg)
		}
		if msg != "" {
			err = fmt.Errorf("%w (%s)", err, msg)
		}
		return nil, nil, err
	}
	return sess, func() error {
		err := cmd.Wait()
		if err != nil && stderr.Len() > 0 {
			return fmt.Errorf("%w: %s", err, strings.TrimSpace(stderr.String()))
		}
		return err
	}, nil
}

func mustResolve(p string) string {
	r, err := filepath.EvalSymlinks(p)
	if err != nil {
		return p
	}
	return r
}

func syncTarget(d paths.Dirs, target string, o syncOpts) error {
	if isDirTarget(target) {
		if strings.HasPrefix(target, "~/") {
			home, _ := os.UserHomeDir()
			target = filepath.Join(home, target[2:])
		}
		abs, err := filepath.Abs(target)
		if err != nil {
			return err
		}
		target = abs
	}
	sess, wait, err := connect(d, target, o)
	if err != nil {
		return err
	}
	closed := false
	defer func() {
		if !closed {
			sess.Close()
			wait()
		}
	}()
	there := target
	if isDirTarget(target) {
		there = shortPath(target)
	}
	init := o.init
	switch {
	case sess.LocalStore == "" && sess.RemoteStore == "":
		return fmt.Errorf("neither this machine nor %s has a store. Create one with `sec init`", there)
	case sess.LocalStore == "":
		if !o.clone {
			return fmt.Errorf("no store here yet. Copy %s's with `sec init --from %s`", there, target)
		}
		init = true
	case sess.RemoteStore == "" && !init && !o.dryRun:
		if !interactive() || !confirm(fmt.Sprintf("%s has no store. Copy this one there?", there), true) {
			return fmt.Errorf("%s has no store; rerun with --init to copy this one there", there)
		}
		init = true
	}
	before := map[string][]*store.Version{}
	if store.Exists(d.Store) {
		st, err := store.Open(d.Store)
		if err != nil {
			return err
		}
		if before, _, err = st.Scan(nil); err != nil {
			return err
		}
	}
	remoteBefore := map[string]string{}
	for k, v := range sess.RemoteFiles {
		remoteBefore[k] = v
	}
	round, err := sess.Exchange(o.dryRun, init)
	if err != nil {
		return err
	}
	rep := syncer.Classify(before, remoteBefore, round)
	printReport(there, rep, round, o.dryRun, sess.RemoteStore == "" && (init || o.dryRun))
	if o.dryRun {
		if len(rep.NewConflicts) > 0 {
			say(yellow("  would conflict: " + strings.Join(rep.NewConflicts, ", ")))
		}
		if len(rep.In)+len(rep.Out)+len(rep.UnlocksIn)+len(rep.UnlocksOut)+len(rep.NewConflicts) == 0 {
			say("%s already in sync with %s %s", green("✓"), there, dim("(dry run)"))
		} else {
			say(dim("  (dry run: nothing was changed)"))
		}
		return nil
	}
	if len(rep.Conflicts) > 0 && !o.clone {
		resolved, err := settle(d, before, o.take)
		if err != nil {
			return err
		}
		if resolved > 0 {
			if _, err := sess.Exchange(false, false); err != nil {
				return err
			}
			say("  %s %s", dim("↑"), dim(fmt.Sprintf("sent %s to %s", plural(resolved, "resolution", "resolutions"), there)))
		}
	}
	closed = true
	sess.Close()
	if err := wait(); err != nil {
		return err
	}
	rememberRemote(d, target)
	remaining := conflictsNow(d, rep)
	secrets := plural(rep.Secrets, "secret", "secrets")
	switch {
	case len(remaining) > 0:
		say("%s synced with %s · %s · %s %s", yellow("!"), there, secrets,
			yellow(plural(len(remaining), "conflict", "conflicts")), dim("(sec resolve)"))
		return &exitError{code: codeConflicts}
	case len(round.Mismatch)+len(round.Rejected) > 0:
		say("%s synced with %s, but some files could not be exchanged (above)", red("!"), there)
		return &exitError{code: 1}
	}
	say("%s in sync with %s · %s", green("✓"), there, secrets)
	return nil
}

func printReport(there string, rep *syncer.Report, r *syncer.Round, dryRun, initialized bool) {
	would := ""
	if dryRun {
		would = "would be "
	}
	line := func(arrow, dir string, cs []syncer.Change) {
		if len(cs) == 0 {
			return
		}
		byKind := map[string][]string{}
		for _, c := range cs {
			byKind[c.Kind] = append(byKind[c.Kind], c.Name)
		}
		var parts []string
		for _, k := range []string{"added", "updated", "removed"} {
			if names := byKind[k]; len(names) > 0 {
				parts = append(parts, fmt.Sprintf("%s%s: %s", would, k, abbreviate(names, 8)))
			}
		}
		say("  %s %s  %s", arrow, dir, strings.Join(parts, " · "))
	}
	if initialized {
		say("  %s created the store on %s", green("+"), there)
	}
	line(green("↓"), "from "+there, rep.In)
	line(green("↑"), "to "+there, rep.Out)
	if len(rep.UnlocksIn) > 0 {
		say("  %s unlock methods from %s: %s", green("↓"), there, strings.Join(rep.UnlocksIn, ", "))
	}
	if len(rep.UnlocksOut) > 0 {
		say("  %s unlock methods to %s: %s", green("↑"), there, strings.Join(rep.UnlocksOut, ", "))
	}
	if dryRun && initialized {
		say("  %s would create the store on %s", green("+"), there)
	}
	verb := "replaced"
	if dryRun {
		verb = "would replace"
	}
	for _, p := range r.Repaired {
		say("  %s %s a damaged copy %s", green("✓"), verb, sanitize(p))
	}
	for _, m := range r.Mismatch {
		say("  %s %s differs between the two sides and both copies look intact; one was altered. Compare them by hand", red("!"), sanitize(m))
	}
	for _, rj := range r.Rejected {
		say("  %s refused %s", red("!"), sanitize(rj))
	}
	if len(rep.NewConflicts) > 0 && !dryRun {
		say("  %s changed on both machines: %s", yellow("!"), strings.Join(rep.NewConflicts, ", "))
	}
}

func abbreviate(names []string, n int) string {
	sort.Strings(names)
	if len(names) <= n {
		return strings.Join(names, ", ")
	}
	return strings.Join(names[:n], ", ") + fmt.Sprintf(" and %d more", len(names)-n)
}

// settle resolves conflicts after a sync: with --take, every conflict between a
// version that was here before the sync and one that arrived; otherwise by
// asking. It returns how many it resolved.
func settle(d paths.Dirs, before map[string][]*store.Version, take string) (int, error) {
	if take == "" {
		if !interactive() {
			return 0, nil
		}
		resp, err := client.Do(d, &proto.Request{Op: proto.OpConflicts})
		if err != nil || len(resp.Conflicts) == 0 {
			return 0, err
		}
		if !confirm(fmt.Sprintf("  Settle %s now?", plural(len(resp.Conflicts), "conflict", "conflicts")), true) {
			return 0, nil
		}
		return resolveInteractive(d, nil)
	}
	resp, err := client.Do(d, &proto.Request{Op: proto.OpConflicts})
	if err != nil {
		return 0, fmt.Errorf("--take needs the store unlocked: %w", err)
	}
	local := map[string]bool{}
	for _, vs := range before {
		for _, v := range vs {
			local[v.ID] = true
		}
	}
	n := 0
	for _, c := range resp.Conflicts {
		var seen []string
		for _, h := range c.Heads {
			seen = append(seen, h.ID)
		}
		keep := pickByTake(c.Heads, local, hostname(), take)
		if keep == "" {
			say("  %s %s has no version from the %s side; settle it with `sec resolve %s`", yellow("!"), c.Name, take, c.Name)
			continue
		}
		r, err := client.Do(d, &proto.Request{Op: proto.OpResolve, Name: c.Name, Keep: keep, Heads: seen})
		if err != nil {
			return n, fmt.Errorf("resolving %s: %w", c.Name, err)
		}
		say("  %s %s", green("✓"), sanitize(r.Message))
		n++
	}
	return n, nil
}

// pickByTake chooses the head to keep for --take: the newest one that arrived
// in this sync (remote) or was here before it (local). For a conflict that
// was already here before the sync, it goes by the machine that wrote each
// version instead.
func pickByTake(heads []proto.VersionInfo, here map[string]bool, me, take string) string {
	arrived, stayed := false, false
	for _, h := range heads {
		if here[h.ID] {
			stayed = true
		} else {
			arrived = true
		}
	}
	for _, h := range heads { // newest first
		var local bool
		if arrived && stayed {
			local = here[h.ID]
		} else {
			local = strings.EqualFold(h.Host, me)
		}
		if local == (take == "local") {
			return h.ID
		}
	}
	return ""
}

// conflictsNow asks the daemon for conflicts, falling back to the report.
func conflictsNow(d paths.Dirs, rep *syncer.Report) []string {
	resp, err := client.Do(d, &proto.Request{Op: proto.OpStatus})
	if err != nil || resp.Status == nil {
		return rep.Conflicts
	}
	return resp.Status.Conflicts
}

func cmdConflicts(d paths.Dirs, args []string) error {
	p, err := parseArgs(args, flag{long: "json"})
	if err != nil {
		return err
	}
	resp, err := client.Do(d, &proto.Request{Op: proto.OpConflicts})
	if err != nil {
		return err
	}
	if p.has("json") {
		return printJSON(resp.Conflicts)
	}
	if len(resp.Conflicts) == 0 {
		say("%s no conflicts", green("✓"))
		return nil
	}
	for _, c := range resp.Conflicts {
		fmt.Printf("%s changed on %s:\n", c.Name, plural(len(c.Heads), "machine", "machines"))
		for i, h := range c.Heads {
			fmt.Printf("  %d  %s\n", i+1, describeVersion(h, false))
		}
	}
	say(dim("Settle with `sec resolve` (asks), or `sec resolve NAME --keep ID`."))
	return nil
}

func cmdResolve(d paths.Dirs, args []string) error {
	p, err := parseArgs(args, flag{long: "keep", value: true}, flag{long: "split"})
	if err != nil {
		return err
	}
	if len(p.pos) > 1 {
		return errors.New("usage: sec resolve [NAME] [--keep ID|newest] [--split]")
	}
	if p.has("keep") || p.has("split") {
		if len(p.pos) != 1 {
			return errors.New("--keep and --split need a NAME")
		}
		resp, err := client.Do(d, &proto.Request{Op: proto.OpResolve, Name: p.pos[0], Keep: strOr(p.str("keep"), "newest"), Split: p.has("split")})
		if err != nil {
			return err
		}
		say("%s %s", green("✓"), resp.Message)
		syncHint(d)
		return nil
	}
	if !interactive() {
		return errors.New("no terminal to ask on; use `sec resolve NAME --keep ID` (ids are in `sec conflicts`)")
	}
	n, err := resolveInteractive(d, p.pos)
	if err != nil {
		return err
	}
	if n > 0 {
		syncHint(d)
	}
	return nil
}

// resolveInteractive walks through conflicts (all of them if names is empty).
func resolveInteractive(d paths.Dirs, names []string) (int, error) {
	resp, err := client.Do(d, &proto.Request{Op: proto.OpConflicts})
	if err != nil {
		return 0, err
	}
	want := map[string]bool{}
	for _, n := range names {
		want[n] = true
	}
	var todo []proto.Conflict
	for _, c := range resp.Conflicts {
		if len(names) == 0 || want[c.Name] {
			todo = append(todo, c)
		}
	}
	if len(todo) == 0 {
		say("%s no conflicts", green("✓"))
		return 0, nil
	}
	status, err := client.Do(d, &proto.Request{Op: proto.OpStatus})
	if err == nil && status.Status.Locked {
		say("Settling conflicts needs the store unlocked.")
		if err := unlock(d, unlockOpts{}); err != nil {
			return 0, err
		}
		if resp, err = client.Do(d, &proto.Request{Op: proto.OpConflicts}); err != nil {
			return 0, err
		}
		todo = todo[:0]
		for _, c := range resp.Conflicts {
			if len(names) == 0 || want[c.Name] {
				todo = append(todo, c)
			}
		}
	}
	me := hostname()
	n := 0
	for _, c := range todo {
		say("")
		say("%s changed on %s:", bold(c.Name), plural(len(c.Heads), "machine", "machines"))
		for i, h := range c.Heads {
			where := h.Host
			if h.Host == me {
				where += " (here)"
			}
			hh := h
			hh.Host = where
			say("  %s  %s", bold(fmt.Sprint(i+1)), describeVersion(hh, false))
		}
		var opts []string
		for i := range c.Heads {
			opts = append(opts, fmt.Sprintf("[%d]", i+1))
		}
		menu := "  Keep " + strings.Join(opts, ", ")
		canSplit := false
		for _, h := range c.Heads[1:] {
			canSplit = canSplit || h.Op == store.OpSet
		}
		if canSplit {
			menu += fmt.Sprintf(", [b]oth (1 stays %s, the others become %s__2…)", c.Name, c.Name)
		}
		menu += ", or [s]kip? "
		for {
			a, err := ask(menu)
			if err != nil {
				return n, err
			}
			var seen []string
			for _, h := range c.Heads {
				seen = append(seen, h.ID)
			}
			req := &proto.Request{Op: proto.OpResolve, Name: c.Name, Heads: seen}
			switch {
			case a == "s" || a == "":
				say(dim("  skipped"))
			case a == "b" && canSplit:
				req.Keep, req.Split = c.Heads[0].ID, true
			default:
				var i int
				if _, err := fmt.Sscan(a, &i); err != nil || i < 1 || i > len(c.Heads) {
					continue
				}
				req.Keep = c.Heads[i-1].ID
			}
			if req.Keep != "" {
				r, err := client.Do(d, req)
				if err != nil {
					return n, err
				}
				say("  %s %s", green("✓"), r.Message)
				n++
			}
			break
		}
	}
	return n, nil
}

// remotes remembers which machines this one syncs with.
type remotes struct {
	Remotes map[string]remote `json:"remotes"`
}

type remote struct {
	LastSync string `json:"last_sync"`
}

func (r remotes) names() []string {
	var out []string
	for n := range r.Remotes {
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}

func remotesFile(d paths.Dirs) string { return filepath.Join(d.State, "remotes.json") }

func loadRemotes(d paths.Dirs) remotes {
	r := remotes{Remotes: map[string]remote{}}
	if b, err := os.ReadFile(remotesFile(d)); err == nil {
		json.Unmarshal(b, &r)
	}
	if r.Remotes == nil {
		r.Remotes = map[string]remote{}
	}
	return r
}

func rememberRemote(d paths.Dirs, target string) {
	r := loadRemotes(d)
	r.Remotes[target] = remote{LastSync: time.Now().UTC().Format(time.RFC3339)}
	b, _ := json.MarshalIndent(r, "", "  ")
	store.WriteFileAtomic(remotesFile(d), append(b, '\n'))
}

func printJSON(v any) error {
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}
