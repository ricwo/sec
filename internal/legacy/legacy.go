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
	sectionRE = regexp.MustCompile(`^# =+ (.+?) =+$`)
	statusRE  = regexp.MustCompile(`^# (ACTIVE|INACTIVE|UNTESTED|PUBLIC|INCONCLUSIVE|ADDED|REVOKED|EXPIRED)\b ?(.*)$`)
	varRE     = regexp.MustCompile(`^(# )?(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=`)
)

// Parse reads an .env file.
func Parse(text string) (*Result, error) {
	lines := strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n")
	res := &Result{}
	seen := map[string]int{}
	section := ""
	// note applies to the run of consecutive variable lines directly below it.
	noteStatus, noteText, inRun := "", "", false
	for i := 0; i < len(lines); i++ {
		ln := lines[i]
		if m := sectionRE.FindStringSubmatch(ln); m != nil {
			section, inRun = m[1], false
			noteStatus, noteText = "", ""
			continue
		}
		m := varRE.FindStringSubmatch(ln)
		if m == nil {
			inRun = false
			if strings.HasPrefix(ln, "#") {
				if sm := statusRE.FindStringSubmatch(ln); sm != nil {
					noteStatus, noteText = sm[1], strings.TrimSpace(sm[2])
				} else {
					// Any other comment directly above a variable is its note.
					noteStatus, noteText = "", strings.TrimSpace(strings.TrimPrefix(ln, "#"))
				}
				continue
			}
			if strings.TrimSpace(ln) != "" {
				res.Skipped = append(res.Skipped, i+1)
			}
			noteStatus, noteText = "", ""
			continue
		}
		if !inRun && i > 0 && !isNoteLine(lines[i-1]) {
			noteStatus, noteText = "", ""
		}
		inRun = true
		commented := m[1] != ""
		name := m[2]
		rest := ln[len(m[0]):]
		start := i
		value, consumed, err := parseValue(rest, lines[i+1:], commented)
		if err != nil {
			return nil, fmt.Errorf("line %d (%s): %w", i+1, name, err)
		}
		i += consumed
		entry := Entry{
			Name: name, Value: value, Section: section,
			Status: noteStatus, Note: noteText, Commented: commented, Line: start + 1,
		}
		if prev, dup := seen[name]; dup {
			// A commented-out copy of a variable that is also set (an old value
			// kept for reference) gives way to the live one, as in python-dotenv.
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

func isNoteLine(ln string) bool {
	return strings.HasPrefix(ln, "#") && !sectionRE.MatchString(ln) && !varRE.MatchString(ln)
}

// parseValue parses the text after "NAME=" following python-dotenv's rules. A
// quoted value may continue on the following lines; consumed is how many of them
// it used. Commented variables continue only on lines that are commented too.
func parseValue(rest string, more []string, commented bool) (value string, consumed int, err error) {
	rest = strings.TrimLeft(rest, " \t")
	if rest == "" {
		return "", 0, nil
	}
	q := rest[0]
	if q != '\'' && q != '"' {
		// Unquoted: everything up to an inline comment, trailing space trimmed.
		v := rest
		if idx := inlineComment(v); idx >= 0 {
			v = v[:idx]
		}
		return strings.TrimRight(v, " \t"), 0, nil
	}
	body := rest[1:]
	for {
		if end, ok := closingQuote(body, q); ok {
			if q == '\'' {
				return unescapeSingle(body[:end]), consumed, nil
			}
			return unescapeDouble(body[:end]), consumed, nil
		}
		if consumed >= len(more) {
			return "", 0, fmt.Errorf("unterminated %c-quoted value", q)
		}
		next := more[consumed]
		if commented {
			var ok bool
			if next, ok = strings.CutPrefix(next, "# "); !ok {
				return "", 0, fmt.Errorf("unterminated %c-quoted value", q)
			}
		}
		body += "\n" + next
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

// closingQuote finds the closing quote. Like python-dotenv's pattern
// '((?:\\'|[^'])*)', a backslash escapes only the quote character itself.
func closingQuote(s string, q byte) (int, bool) {
	for i := 0; i < len(s); i++ {
		switch {
		case s[i] == '\\' && i+1 < len(s) && s[i+1] == q:
			i++
		case s[i] == q:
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
