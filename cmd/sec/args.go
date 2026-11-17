package main

import (
	"fmt"
	"strings"
)

// flag describes one option. Options may appear anywhere before "--".
type flag struct {
	long  string
	short string
	value bool // takes a value
}

type parsed struct {
	pos     []string
	vals    map[string]string
	set     map[string]bool
	rest    []string
	hasRest bool
}

func (p *parsed) has(name string) bool { return p.set[name] }

func (p *parsed) str(name string) *string {
	if !p.set[name] {
		return nil
	}
	v := p.vals[name]
	return &v
}

func parseArgs(args []string, flags ...flag) (*parsed, error) {
	p := &parsed{vals: map[string]string{}, set: map[string]bool{}}
	byLong, byShort := map[string]flag{}, map[string]flag{}
	for _, f := range flags {
		byLong[f.long] = f
		if f.short != "" {
			byShort[f.short] = f
		}
	}
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "--":
			p.rest, p.hasRest = args[i+1:], true
			return p, nil
		case strings.HasPrefix(a, "--"):
			name, val, hasVal := strings.Cut(a[2:], "=")
			f, ok := byLong[name]
			if !ok {
				return nil, fmt.Errorf("unknown option --%s", name)
			}
			if f.value && !hasVal {
				if i+1 >= len(args) {
					return nil, fmt.Errorf("--%s needs a value", name)
				}
				i++
				val = args[i]
			} else if !f.value && hasVal {
				return nil, fmt.Errorf("--%s takes no value", name)
			}
			p.set[f.long], p.vals[f.long] = true, val
		case len(a) > 1 && a[0] == '-':
			f, ok := byShort[a[1:]]
			if !ok {
				return nil, fmt.Errorf("unknown option %s", a)
			}
			if f.value {
				if i+1 >= len(args) {
					return nil, fmt.Errorf("%s needs a value", a)
				}
				i++
				p.vals[f.long] = args[i]
			}
			p.set[f.long] = true
		default:
			p.pos = append(p.pos, a)
		}
	}
	return p, nil
}
