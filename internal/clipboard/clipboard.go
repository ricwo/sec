// Package clipboard puts secret values on the system clipboard, takes them off
// again, and reads values to store. It is used by short-lived processes, so a
// value stays in memory no longer than the copy or paste takes.
package clipboard

import (
	"errors"
	"strings"
)

// ErrEmpty means the clipboard holds no text.
var ErrEmpty = errors.New("the clipboard is empty, or holds no text")

// Copied is a value sec put on the clipboard.
type Copied struct {
	// Concealed is set when the value is marked so that clipboard managers
	// which honour the marker do not record it.
	Concealed bool

	mark string // identifies the clipboard contents, to see whether they changed
}

// Read returns the clipboard's text without surrounding white space, which is
// easily selected along with a key.
func Read() (string, error) {
	s, err := read()
	if err != nil {
		return "", err
	}
	if s = strings.TrimSpace(s); s == "" {
		return "", ErrEmpty
	}
	return s, nil
}

// Write puts value on the clipboard.
func Write(value string) (*Copied, error) {
	if value == "" {
		return nil, errors.New("nothing to copy")
	}
	return write(value)
}
