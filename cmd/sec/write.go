package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/ricwo/sec/internal/client"
	"github.com/ricwo/sec/internal/legacy"
	"github.com/ricwo/sec/internal/paths"
	"github.com/ricwo/sec/internal/proto"
)

var metaFlags = []flag{{long: "note", value: true}, {long: "section", value: true}, {long: "status", value: true}}

func cmdAdd(d paths.Dirs, args []string) error {
	p, err := parseArgs(args, append(metaFlags, flag{long: "replace"})...)
	if err != nil {
		return err
	}
	if len(p.pos) != 1 {
		return errors.New("usage: sec add NAME [--note TEXT] [--section NAME] [--status S] [--replace]. The value comes from stdin, or a hidden prompt on a terminal")
	}
	name := p.pos[0]
	var value string
	if stdinTTY {
		if value, err = readSecret(fmt.Sprintf("value for %s (hidden): ", name)); err != nil {
			return err
		}
	} else {
		if value, err = readStdin(); err != nil {
			return err
		}
	}
	if value == "" {
		return errors.New("empty value; nothing stored")
	}
	_, err = client.Do(d, &proto.Request{
		Op: proto.OpAdd, Name: name, Value: &value, Replace: p.has("replace"),
		Note: p.str("note"), Section: p.str("section"), Status: p.str("status"),
	})
	if err != nil {
		return err
	}
	verb := "stored"
	if p.has("replace") {
		verb = "updated"
	}
	say("%s %s %s", green("✓"), verb, bold(name))
	syncHint(d)
	return nil
}

func cmdEdit(d paths.Dirs, args []string) error {
	p, err := parseArgs(args, metaFlags...)
	if err != nil {
		return err
	}
	if len(p.pos) != 1 || (!p.has("note") && !p.has("section") && !p.has("status")) {
		return errors.New("usage: sec edit NAME [--note TEXT] [--section NAME] [--status S]")
	}
	resp, err := client.Do(d, &proto.Request{
		Op: proto.OpEdit, Name: p.pos[0], Note: p.str("note"), Section: p.str("section"), Status: p.str("status"),
	})
	if err != nil {
		return err
	}
	if resp.Message != "" {
		say("%s: %s", p.pos[0], resp.Message)
		return nil
	}
	say("%s updated %s", green("✓"), bold(p.pos[0]))
	syncHint(d)
	return nil
}

func cmdRm(d paths.Dirs, args []string) error {
	p, err := parseArgs(args, flag{long: "note", value: true})
	if err != nil {
		return err
	}
	if len(p.pos) != 1 {
		return errors.New("usage: sec rm NAME [--note WHY]")
	}
	if _, err := client.Do(d, &proto.Request{Op: proto.OpRemove, Name: p.pos[0], Note: p.str("note")}); err != nil {
		return err
	}
	say("%s deleted %s %s", green("✓"), bold(p.pos[0]), dim("(its history stays; sec history "+p.pos[0]+")"))
	syncHint(d)
	return nil
}

func syncHint(d paths.Dirs) {
	if rs := loadRemotes(d); len(rs.Remotes) > 0 {
		say(dim("  share it with `sec sync`"))
	}
}

func cmdHistory(d paths.Dirs, args []string) error {
	p, err := parseArgs(args, flag{long: "json"})
	if err != nil {
		return err
	}
	if len(p.pos) != 1 {
		return errors.New("usage: sec history NAME")
	}
	resp, err := client.Do(d, &proto.Request{Op: proto.OpHistory, Name: p.pos[0]})
	if err != nil {
		return err
	}
	warnAll(resp.Warnings)
	if p.has("json") {
		return printJSON(resp.History)
	}
	fmt.Printf("%s, %s (oldest first)\n", p.pos[0], plural(len(resp.History), "version", "versions"))
	for _, v := range resp.History {
		fmt.Println("  " + describeVersion(v, true))
	}
	return nil
}

// describeVersion is one line about a version, for history and conflicts.
func describeVersion(v proto.VersionInfo, markHead bool) string {
	by := v.By
	if by == "" {
		by = "-"
	}
	what := ""
	switch {
	case v.Op == "delete":
		what = "deleted"
	case v.ValueFP != "":
		what = fmt.Sprintf("value %s (%d chars)", v.ValueFP, v.Length)
	}
	parts := []string{localTime(v.Time), fmt.Sprintf("%-14s", v.Host), fmt.Sprintf("%-22s", by), shortID(v.ID)}
	if v.Status != "" {
		parts = append(parts, fmt.Sprintf("%-10s", v.Status))
	}
	if what != "" {
		parts = append(parts, what)
	}
	line := strings.Join(parts, "  ")
	if v.Note != "" {
		n, _, _ := strings.Cut(v.Note, " | ")
		line += "  " + paint(stdoutTTY, "2", n)
	}
	if len(v.Parents) > 1 {
		line += paint(stdoutTTY, "2", "  (settled a conflict)")
	}
	if markHead && v.Head {
		line += paint(stdoutTTY, "32", "  ← current")
	}
	return line
}

// shortID is the random tail of a version id. The head of a UUIDv7 is its
// timestamp, which versions written close together share.
func shortID(id string) string {
	if len(id) < 8 {
		return id
	}
	return id[len(id)-8:]
}

func cmdImport(d paths.Dirs, args []string) error {
	p, err := parseArgs(args, flag{long: "replace"}, flag{long: "dry-run", short: "n"})
	if err != nil {
		return err
	}
	if len(p.pos) > 1 {
		return errors.New("usage: sec import [FILE] [--replace] [-n]")
	}
	file := ""
	if len(p.pos) == 1 {
		file = p.pos[0]
	} else {
		home, _ := os.UserHomeDir()
		file = filepath.Join(home, ".secrets", ".env")
	}
	return importFile(d, file, p.has("replace"), p.has("dry-run"))
}

func importFile(d paths.Dirs, file string, replace, dryRun bool) error {
	data, err := os.ReadFile(file)
	if err != nil {
		return err
	}
	parsed, err := legacy.Parse(string(data))
	if err != nil {
		return fmt.Errorf("%s: %w", file, err)
	}
	var entries []proto.ImportEntry
	inactive := 0
	for _, e := range parsed.Entries {
		status := e.Status
		if e.Commented {
			// A commented-out variable is not in use, whatever the comment
			// above its group says.
			if status != "INACTIVE" && status != "REVOKED" && status != "EXPIRED" {
				status = "INACTIVE"
			}
			inactive++
		}
		if e.Value == "" {
			warn(fmt.Sprintf("%s has an empty value; skipped", e.Name))
			continue
		}
		if strings.Contains(e.Value, "${") {
			warn(fmt.Sprintf("%s contains ${…}; it is stored as written, without expanding variables", e.Name))
		}
		entries = append(entries, proto.ImportEntry{Name: e.Name, Value: e.Value, Status: status, Note: e.Note, Section: e.Section})
	}
	if len(parsed.Skipped) > 0 {
		nums := make([]string, len(parsed.Skipped))
		for i, n := range parsed.Skipped {
			nums[i] = fmt.Sprint(n)
		}
		warn(fmt.Sprintf("skipped %s %s: not NAME=value (contents not shown)", map[bool]string{true: "line", false: "lines"}[len(nums) == 1], strings.Join(nums, ", ")))
	}
	resp, err := client.Do(d, &proto.Request{Op: proto.OpImport, Entries: entries, Replace: replace, DryRun: dryRun})
	if err != nil {
		return err
	}
	r := resp.Import
	verb := "imported"
	if dryRun {
		verb = "would import"
	}
	say("%s %s from %s: %d added, %d updated, %d unchanged", green("✓"), verb, file, len(r.Added), len(r.Updated), len(r.Same))
	if inactive > 0 {
		say(dim(fmt.Sprintf("  %d commented out in the file: stored with their status, never handed out", inactive)))
	}
	if len(r.Differs) > 0 {
		say(yellow(fmt.Sprintf("  %d already here with a different value or notes, left alone: %s", len(r.Differs), strings.Join(r.Differs, ", "))))
		say(dim("  rerun with --replace to take the file's version"))
	}
	if !dryRun && len(r.Added)+len(r.Updated) > 0 {
		syncHint(d)
	}
	return nil
}
