package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/ricwo/sec/internal/audit"
	"github.com/ricwo/sec/internal/client"
	"github.com/ricwo/sec/internal/paths"
	"github.com/ricwo/sec/internal/proto"
	"github.com/ricwo/sec/internal/store"
)

func cmdLog(d paths.Dirs, args []string) error {
	p, err := parseArgs(args,
		flag{long: "agent", value: true}, flag{long: "session", value: true}, flag{long: "since", value: true},
		flag{long: "limit", short: "n", value: true}, flag{long: "long", short: "l"}, flag{long: "json"},
		flag{long: "verify"}, flag{long: "match"}, flag{long: "unused"}, flag{long: "all"})
	if err != nil {
		return err
	}
	if len(p.pos) > 1 {
		return errors.New("usage: sec log [PATTERN] [--agent NAME] [--session ID] [--since 7d] [-n 50] [-l] [--json]")
	}
	if _, err := os.Stat(d.AuditDB()); err != nil {
		say("No audit log yet at %s; it starts with the daemon's first request.", d.AuditDB())
		return nil
	}
	lg, err := audit.Open(d.AuditDB())
	if err != nil {
		return err
	}
	defer lg.Close()
	switch {
	case p.has("verify"):
		n, head, err := lg.Verify()
		if err != nil {
			return &exitError{code: 1, msg: fmt.Sprintf("audit log damaged after %d good rows: %v", n, err)}
		}
		say("%s %s, hash chain intact", green("✓"), plural(int(n), "row", "rows"))
		fmt.Println(head)
		return nil
	case p.has("unused"):
		return logUnused(d, lg, strOr(p.str("since"), "90d"))
	}
	f := audit.Filter{Limit: 50}
	if len(p.pos) == 1 {
		f.Key = p.pos[0]
	}
	f.Agent = strOr(p.str("agent"), "")
	f.Session = strOr(p.str("session"), "")
	if s := p.str("since"); s != nil {
		if f.Since, err = parseSince(*s); err != nil {
			return err
		}
	}
	if n := p.str("limit"); n != nil {
		if f.Limit, err = strconv.Atoi(*n); err != nil {
			return fmt.Errorf("bad -n %q", *n)
		}
	}
	if p.has("all") {
		f.Limit = 0
	}
	if p.has("match") {
		value, err := readValue("the value to look for (hidden): ")
		if err != nil {
			return err
		}
		resp, err := client.Do(d, &proto.Request{Op: proto.OpMatch, Value: &value})
		if err != nil {
			return err
		}
		if p.has("json") {
			return printJSON(resp.Matches)
		}
		if len(resp.Matches) == 0 {
			say("No request in this machine's log handed out or stored that value.")
			return nil
		}
		say("%s handed out or stored that value:", plural(len(resp.Matches), "request", "requests"))
		for _, m := range resp.Matches {
			e, _ := lg.Query(audit.Filter{Seq: m.Seq})
			if len(e) == 1 {
				printEvent(e[0], p.has("long"))
			}
		}
		return nil
	}
	evs, err := lg.Query(f)
	if err != nil {
		return err
	}
	if p.has("json") {
		if evs == nil {
			evs = []audit.Event{}
		}
		return printJSON(evs)
	}
	for _, e := range evs {
		printEvent(e, p.has("long"))
	}
	return nil
}

func printEvent(e audit.Event, long bool) {
	t, _ := time.Parse(time.RFC3339Nano, e.Time)
	who := e.Agent
	if e.Session != "" {
		s := e.Session
		if len(s) > 8 {
			s = s[:8]
		}
		who += " " + s
	}
	if who == "" {
		who = "-"
	}
	if e.Agent != "" && !e.Verified {
		who += "?"
	}
	outcome := fmt.Sprintf("%-9s", e.Outcome)
	switch e.Outcome {
	case audit.OK:
		outcome = paint(stdoutTTY, "32", outcome)
	case audit.Denied, audit.Failed:
		outcome = paint(stdoutTTY, "31", outcome)
	case audit.Locked, audit.NotFound:
		outcome = paint(stdoutTTY, "33", outcome)
	}
	where := eventPath(e)
	if e.Branch != "" {
		where += " (" + e.Branch + ")"
	}
	fmt.Printf("%s  %-22s %-9s %-26s %s %s\n", t.Local().Format("01-02 15:04:05"), sanitize(who), e.Op, e.Key, outcome, sanitize(where))
	if !long {
		return
	}
	detail := func(k, v string) {
		if v != "" {
			fmt.Printf("    %-9s %s\n", k, v)
		}
	}
	cmd := sanitize(strings.ReplaceAll(e.Parent, "\n", "\x00"))
	cmd = strings.ReplaceAll(cmd, `\x00`, "\n")
	if lines := strings.Split(cmd, "\n"); len(lines) > 3 {
		cmd = strings.Join(lines[:3], "\n              ") + fmt.Sprintf(" … (%d more lines; --json has all)", len(lines)-3)
	} else {
		cmd = strings.Join(lines, "\n              ")
	}
	detail("command", cmd)
	detail("reason", sanitize(e.Reason))
	detail("detail", sanitize(e.Detail))
	detail("process", fmt.Sprintf("pid %d %s", e.PeerPID, sanitize(e.Exe)))
	if e.Agent != "" {
		v := "claimed only (its process is not among the caller's parents)"
		if e.Verified {
			v = fmt.Sprintf("agent process %d is a parent", e.AgentPID)
		}
		detail("agent", sanitize(fmt.Sprintf("%s %s, %s", e.Agent, e.AgentVersion, v)))
	}
	detail("session", sanitize(e.Session))
	detail("pane", sanitize(e.Pane))
	detail("version", e.Version)
	if e.ValueFP != "" {
		detail("value", e.ValueFP[:16])
	}
}

func shortPath(p string) string {
	if home, err := os.UserHomeDir(); err == nil && p != "" {
		if rest, ok := strings.CutPrefix(p, home); ok {
			return "~" + rest
		}
	}
	return p
}

func logUnused(d paths.Dirs, lg *audit.Log, since string) error {
	t, err := parseSince(since)
	if err != nil {
		return err
	}
	st, err := store.Open(d.Store)
	if err != nil {
		return err
	}
	vs, _, err := st.Scan(nil)
	if err != nil {
		return err
	}
	used, err := lg.UsedKeys(t)
	if err != nil {
		return err
	}
	var names []string
	for n, e := range store.BuildAll(vs) {
		if !e.Deleted() && used[n] == "" {
			names = append(names, n)
		}
	}
	sort.Strings(names)
	first, _ := lg.Start()
	start := t
	if ft, err := time.Parse(time.RFC3339Nano, first); err == nil && ft.After(t) {
		start = ft
		say(dim(fmt.Sprintf("The log starts %s, so this covers less than %s.", ft.Local().Format("2006-01-02"), since)))
	}
	say("%s not handed out since %s:", plural(len(names), "secret", "secrets"), start.Local().Format("2006-01-02"))
	for _, n := range names {
		fmt.Println(n)
	}
	return nil
}

// eventPath is where a request came from: the repository, or the directory.
func eventPath(e audit.Event) string {
	if e.Repo != "" {
		return shortPath(e.Repo)
	}
	return shortPath(e.Cwd)
}

// parseSince accepts durations (90m, 24h, 7d, 2w) and dates (2026-11-01).
func parseSince(s string) (time.Time, error) {
	if t, err := time.ParseInLocation("2006-01-02", s, time.Local); err == nil {
		return t, nil
	}
	if len(s) > 1 {
		if n, err := strconv.Atoi(s[:len(s)-1]); err == nil {
			switch s[len(s)-1] {
			case 'd':
				return time.Now().AddDate(0, 0, -n), nil
			case 'w':
				return time.Now().AddDate(0, 0, -7*n), nil
			}
		}
	}
	dur, err := time.ParseDuration(s)
	if err != nil {
		return time.Time{}, fmt.Errorf("bad --since %q: use 24h, 7d, 2w or a date like 2026-11-01", s)
	}
	return time.Now().Add(-dur), nil
}

func readValue(prompt string) (string, error) {
	if stdinTTY {
		return readSecret(prompt)
	}
	return readStdin()
}

const maxValue = 1 << 20

var errValueTooLarge = fmt.Errorf("the value is larger than %d bytes; sec stores keys and tokens, not files", maxValue)

// readStdin reads a value from stdin, without its trailing newline.
func readStdin() (string, error) {
	b, err := io.ReadAll(io.LimitReader(os.Stdin, maxValue+1))
	if err != nil {
		return "", err
	}
	if len(b) > maxValue {
		return "", errValueTooLarge
	}
	return strings.TrimRight(string(b), "\r\n"), nil
}
