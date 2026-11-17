// Package legacy reads .env files: plain ones, and the annotated format of the
// original sec, where a status comment above a group of variables describes them
// and section headers group them:
//
//	# ===== openai =====
//
//	# ACTIVE (200) | in: app/.env
//	OPENAI_API_KEY=sk-...
//	# INACTIVE (401) | rotated
//	# OPENAI_API_KEY__2=sk-...
//
// Values are parsed the way python-dotenv parses them, without variable
// interpolation.
package legacy

import (
	"fmt"
	"regexp"
	"strings"
)

// Entry is one variable.
type Entry struct {
	Name      string
	Value     string
	Section   string
	Status    string
	Note      string
	Commented bool // written as "# NAME=value": kept for the record, never served
	Line      int
}

// Result is a parsed file.
type Result struct {
	Entries []Entry
	// Skipped lists line numbers of non-comment lines that are not NAME=value.
	// Their content is never reported, since it may be a secret.
	Skipped []int
}

var (
	sectionRE   = regexp.MustCompile(`^# =+ (.+?) =+$`)
	statusRE    = regexp.MustCompile(`^# (ACTIVE|INACTIVE|UNTESTED|PUBLIC|INCONCLUSIVE|ADDED|REVOKED|EXPIRED)\b ?(.*)$`)
	varRE       = regexp.MustCompile(`^(?:export[ \t]+)?([A-Za-z_][A-Za-z0-9_]*)[ \t]*=`)
	commentedRE = regexp.MustCompile(`^#+[ \t]*(?:export[ \t]+)?([A-Za-z_][A-Za-z0-9_]*)[ \t]*=`)
)

// Parse reads an .env file.
//
// Only a status line ("# ACTIVE …") directly above a group of variables becomes
// their status and note; other comments are never kept, since they often hold
// old values. Every commented-out assignment ("# NAME=…", "#NAME=…") is an
// entry marked Commented.
func Parse(text string) (*Result, error) {
	text = strings.TrimPrefix(text, "\uFEFF")
	text = strings.ReplaceAll(text, "\r\n", "\n")
	text = strings.ReplaceAll(text, "\r", "\n")
	lines := strings.Split(text, "\n")
	res := &Result{}
	seen := map[string]int{}
	section := ""
	// The status line directly above the current group of variables, if any.
	noteStatus, noteText := "", ""
	inGroup := false
	reset := func() { noteStatus, noteText, inGroup = "", "", false }
	for i := 0; i < len(lines); i++ {
		ln := lines[i]
		var (
			name      string
			rest      string
			commented bool
		)
		switch {
		case sectionRE.MatchString(ln):
			section = sectionRE.FindStringSubmatch(ln)[1]
			reset()
			continue
		case commentedRE.MatchString(ln):
			m := commentedRE.FindStringSubmatch(ln)
			name, rest, commented = m[1], ln[len(m[0]):], true
		case strings.HasPrefix(ln, "#"):
			if m := statusRE.FindStringSubmatch(ln); m != nil {
				noteStatus, noteText, inGroup = m[1], strings.TrimSpace(m[2]), false
			} else {
				reset()
			}
			continue
		case varRE.MatchString(ln):
			m := varRE.FindStringSubmatch(ln)
			name, rest = m[1], ln[len(m[0]):]
		default:
			if strings.TrimSpace(ln) != "" {
				res.Skipped = append(res.Skipped, i+1)
			}
			reset()
			continue
		}
		if !inGroup && i > 0 && !statusRE.MatchString(lines[i-1]) && !varRE.MatchString(lines[i-1]) && !commentedRE.MatchString(lines[i-1]) {
			noteStatus, noteText = "", ""
		}
		inGroup = true
		start := i
		var more []string
		if !commented {
			more = lines[i+1:]
		}
		value, consumed, ok := parseValue(rest, more)
		if !ok {
			if !commented {
				res.Skipped = append(res.Skipped, start+1)
			}
			continue
		}
		i += consumed
		entry := Entry{
			Name: name, Value: value, Section: section,
			Status: noteStatus, Note: noteText, Commented: commented, Line: start + 1,
		}
		if prev, dup := seen[name]; dup {
			// A commented-out copy of a variable that is also set (an old value
			// kept for reference) gives way to the live one.
			switch {
			case commented:
				continue
			case res.Entries[prev].Commented:
				res.Entries[prev] = entry
				continue
			}
			return nil, fmt.Errorf("%s appears twice (lines %d and %d)", name, res.Entries[prev].Line, start+1)
		}
		seen[name] = len(res.Entries)
		res.Entries = append(res.Entries, entry)
	}
	return res, nil
}

// parseValue parses the text after "NAME=" the way python-dotenv does. A quoted
// value may continue on the following lines (more); consumed is how many it
// used. ok is false for a line python-dotenv would reject: an unterminated
// quote, or text after the closing quote.
func parseValue(rest string, more []string) (value string, consumed int, ok bool) {
	trimmed := strings.TrimLeft(rest, " \t")
	if trimmed == "" {
		return "", 0, true
	}
	q := trimmed[0]
	if q != '\'' && q != '"' {
		if trimmed != rest && trimmed[0] == '#' {
			return "", 0, true // "KEY= # comment"
		}
		v := trimmed
		if idx := inlineComment(v); idx >= 0 {
			v = v[:idx]
		}
		return strings.TrimRight(v, " \t"), 0, true
	}
	body := trimmed[1:]
	for {
		if end, found := closingQuote(body, q); found {
			after := body[end+1:]
			if nl := strings.LastIndexByte(after, '\n'); nl >= 0 {
				after = after[nl+1:]
			}
			after = strings.TrimLeft(after, " \t")
			if after != "" && after[0] != '#' {
				return "", 0, false
			}
			if q == '\'' {
				return unescapeSingle(body[:end]), consumed, true
			}
			return unescapeDouble(body[:end]), consumed, true
		}
		if consumed >= len(more) {
			return "", 0, false
		}
		body += "\n" + more[consumed]
		consumed++
	}
}

func inlineComment(v string) int {
	for i := 1; i < len(v); i++ {
		if v[i] == '#' && (v[i-1] == ' ' || v[i-1] == '\t') {
			return i - 1
		}
	}
	return -1
}

// closingQuote finds the closing quote. As in python-dotenv, a backslash
// escapes the character after it, whatever that is.
func closingQuote(s string, q byte) (int, bool) {
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '\\':
			i++
		case q:
			return i, true
		}
	}
	return 0, false
}

func unescapeSingle(s string) string {
	return strings.NewReplacer(`\\`, `\`, `\'`, `'`).Replace(s)
}

func unescapeDouble(s string) string {
	return strings.NewReplacer(
		`\\`, `\`, `\'`, `'`, `\"`, `"`,
		`\a`, "\a", `\b`, "\b", `\f`, "\f", `\n`, "\n", `\r`, "\r", `\t`, "\t", `\v`, "\v",
	).Replace(s)
}
