package clipboard

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
)

// tool is one of the programs that reach the clipboard.
type tool struct {
	env                string // set when the display it needs is there
	copy, paste, empty []string
}

var tools = []tool{
	{"WAYLAND_DISPLAY", []string{"wl-copy", "--type", "text/plain"}, []string{"wl-paste", "--no-newline"}, []string{"wl-copy", "--clear"}},
	{"DISPLAY", []string{"xclip", "-selection", "clipboard", "-in"}, []string{"xclip", "-selection", "clipboard", "-out"}, nil},
	{"DISPLAY", []string{"xsel", "--clipboard", "--input"}, []string{"xsel", "--clipboard", "--output"}, []string{"xsel", "--clipboard", "--delete"}},
}

func find() (tool, error) {
	for _, t := range tools {
		if os.Getenv(t.env) == "" {
			continue
		}
		if _, err := exec.LookPath(t.copy[0]); err == nil {
			return t, nil
		}
	}
	return tool{}, errors.New("no clipboard here: install wl-clipboard (Wayland) or xclip or xsel (X11), in a desktop session")
}

func write(value string) (*Copied, error) {
	t, err := find()
	if err != nil {
		return nil, err
	}
	if err := feed(t.copy, value); err != nil {
		return nil, fmt.Errorf("copying to the clipboard: %w", err)
	}
	return &Copied{mark: digest(value)}, nil
}

// feed runs argv with value on stdin. xclip stays running to serve the
// clipboard, so it must not inherit a pipe someone waits on.
func feed(argv []string, value string) error {
	cmd := exec.Command(argv[0], argv[1:]...)
	cmd.Stdin = strings.NewReader(value)
	return cmd.Run()
}

// Clear empties the clipboard, unless something else was copied since.
func (c *Copied) Clear() error {
	t, err := find()
	if err != nil {
		return err
	}
	now, err := exec.Command(t.paste[0], t.paste[1:]...).Output()
	if err != nil || digest(string(now)) != c.mark {
		return err
	}
	if t.empty == nil {
		return feed(t.copy, "")
	}
	return exec.Command(t.empty[0], t.empty[1:]...).Run()
}

func read() (string, error) {
	t, err := find()
	if err != nil {
		return "", err
	}
	out, err := exec.Command(t.paste[0], t.paste[1:]...).Output()
	if err != nil {
		return "", ErrEmpty // how these tools report an empty clipboard
	}
	return string(out), nil
}

func digest(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}
