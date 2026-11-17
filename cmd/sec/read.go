package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"syscall"

	"github.com/ricwo/sec/internal/client"
	"github.com/ricwo/sec/internal/paths"
	"github.com/ricwo/sec/internal/proto"
	"github.com/ricwo/sec/internal/store"
)

func cmdLs(d paths.Dirs, args []string) error {
	p, err := parseArgs(args, flag{long: "long", short: "l"}, flag{long: "json"})
	if err != nil {
		return err
	}
	req := &proto.Request{Op: proto.OpList, Long: p.has("long")}
	if len(p.pos) > 0 {
		req.Pattern = p.pos[0] // like the original sec, extra words are ignored
	}
	resp, err := client.Do(d, req)
	if err != nil {
		return err
	}
	warnAll(resp.Warnings)
	if p.has("json") {
		items := resp.List
		if items == nil {
			items = []proto.Item{}
		}
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(items)
	}
	w := 4
	for _, it := range resp.List {
		w = max(w, len(it.Name))
	}
	for _, it := range resp.List {
		note := it.Note
		if !p.has("long") {
			note, _, _ = strings.Cut(note, " | ")
		}
		note = sanitize(note)
		if it.Conflict {
			note = paint(stdoutTTY, "33", "conflict (sec resolve "+it.Name+")") + "  " + note
		}
		status := sanitize(it.Status)
		if status == "" {
			status = "-"
		}
		section := sanitize(it.Section)
		if len(section) > 16 {
			section = section[:16]
		}
		fmt.Println(strings.TrimRight(fmt.Sprintf("%-*s  %-12s %-16s %s", w, it.Name, status, section, note), " "))
	}
	return nil
}

func valueRequest(op string, specs []string, reason *string) *proto.Request {
	req := &proto.Request{Op: op, Specs: specs}
	if reason != nil {
		req.Reason = *reason
	}
	return req
}

func cmdGet(d paths.Dirs, args []string) error {
	p, err := parseArgs(args, flag{long: "reason", value: true})
	if err != nil {
		return err
	}
	if len(p.pos) != 1 || strings.Contains(p.pos[0], "=") {
		return errors.New("usage: sec get NAME")
	}
	resp, err := client.Do(d, valueRequest(proto.OpGet, p.pos, p.str("reason")))
	if err != nil {
		return err
	}
	warnAll(resp.Warnings)
	os.Stdout.WriteString(resp.Values[0].Value)
	if stdoutTTY {
		os.Stdout.WriteString("\n")
	}
	return nil
}

func cmdRun(d paths.Dirs, args []string) error {
	p, err := parseArgs(args, flag{long: "reason", value: true})
	if err != nil {
		return err
	}
	if !p.hasRest {
		return errors.New("usage: sec run SPEC [SPEC...] -- CMD [ARGS]")
	}
	if len(p.rest) == 0 {
		return errors.New("no command after --")
	}
	targets := map[string]bool{}
	for _, spec := range p.pos {
		t, _, _ := strings.Cut(spec, "=")
		if targets[t] {
			return fmt.Errorf("%s is set twice", t)
		}
		targets[t] = true
	}
	var values []proto.KV
	if len(p.pos) > 0 {
		resp, err := client.Do(d, valueRequest(proto.OpRun, p.pos, p.str("reason")))
		if err != nil {
			return err
		}
		if err := checkTargets(p.pos, resp.Values); err != nil {
			return err
		}
		warnAll(resp.Warnings)
		values = resp.Values
	}
	env := mergeEnv(os.Environ(), values)
	path, err := exec.LookPath(p.rest[0])
	if err != nil {
		return &exitError{msg: err.Error(), code: 127}
	}
	return syscall.Exec(path, p.rest, env)
}

// checkTargets makes sure the daemon answered with exactly the variables asked
// for: names that end up in a shell (through `sec env`) must not come from it.
func checkTargets(specs []string, values []proto.KV) error {
	want := map[string]bool{}
	for _, s := range specs {
		t, _, _ := strings.Cut(s, "=")
		want[t] = true
	}
	if len(values) != len(want) {
		return errors.New("the daemon's answer does not match the request")
	}
	for _, kv := range values {
		if !want[kv.Target] || !store.ValidName(kv.Target) {
			return errors.New("the daemon's answer does not match the request")
		}
	}
	return nil
}

// mergeEnv sets the values in env, replacing variables of the same name: with a
// duplicate, most programs would see whichever comes first.
func mergeEnv(env []string, values []proto.KV) []string {
	set := map[string]bool{}
	for _, kv := range values {
		set[kv.Target] = true
	}
	out := make([]string, 0, len(env)+len(values))
	for _, e := range env {
		if k, _, _ := strings.Cut(e, "="); !set[k] {
			out = append(out, e)
		}
	}
	for _, kv := range values {
		out = append(out, kv.Target+"="+kv.Value)
	}
	return out
}

func cmdEnv(d paths.Dirs, args []string) error {
	p, err := parseArgs(args, flag{long: "reason", value: true})
	if err != nil {
		return err
	}
	if len(p.pos) == 0 {
		return errors.New("usage: sec env SPEC [SPEC...]")
	}
	resp, err := client.Do(d, valueRequest(proto.OpEnv, p.pos, p.str("reason")))
	if err != nil {
		return err
	}
	if err := checkTargets(p.pos, resp.Values); err != nil {
		return err
	}
	warnAll(resp.Warnings)
	for _, kv := range resp.Values {
		fmt.Printf("export %s=%s\n", kv.Target, shellQuote(kv.Value))
	}
	return nil
}
