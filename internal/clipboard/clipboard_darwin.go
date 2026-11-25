package clipboard

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
)

// Absolute paths, so nothing on PATH can stand in for these.
const (
	osascript = "/usr/bin/osascript"
	pbpaste   = "/usr/bin/pbpaste"
)

// writeScript reads the value from stdin, so it never appears in an argument
// list. It keeps the value off other devices (Universal Clipboard) and marks it
// as concealed, a convention clipboard managers follow (nspasteboard.org). It
// prints the change count that identifies these clipboard contents.
const writeScript = `
ObjC.import('AppKit');
const data = $.NSFileHandle.fileHandleWithStandardInput.readDataToEndOfFile;
const value = $.NSString.alloc.initWithDataEncoding(data, $.NSUTF8StringEncoding);
const pb = $.NSPasteboard.generalPasteboard;
pb.prepareForNewContentsWithOptions(1);
if (!pb.setStringForType(value, 'public.utf8-plain-text')) throw new Error('the clipboard refused the value');
pb.setStringForType($(''), 'org.nspasteboard.ConcealedType');
String(pb.changeCount);
`

// clearScript empties the clipboard if its change count is still the given one.
const clearScript = `
function run(argv) {
  ObjC.import('AppKit');
  const pb = $.NSPasteboard.generalPasteboard;
  if (String(pb.changeCount) === argv[0]) pb.clearContents;
}
`

func write(value string) (*Copied, error) {
	cmd := exec.Command(osascript, "-l", "JavaScript", "-e", writeScript)
	cmd.Stdin = strings.NewReader(value)
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("copying to the clipboard: %w", describe(err))
	}
	return &Copied{Concealed: true, mark: strings.TrimSpace(string(out))}, nil
}

// Clear empties the clipboard, unless something else was copied since.
func (c *Copied) Clear() error {
	return exec.Command(osascript, "-l", "JavaScript", "-e", clearScript, c.mark).Run()
}

func read() (string, error) {
	cmd := exec.Command(pbpaste, "-Prefer", "txt")
	// pbpaste follows the locale; without one it would garble non-ASCII text.
	cmd.Env = append(os.Environ(), "LC_CTYPE=UTF-8")
	out, err := cmd.Output()
	if err != nil {
		return "", fmt.Errorf("reading the clipboard: %w", describe(err))
	}
	return string(out), nil
}

// describe adds what a failed command said on stderr.
func describe(err error) error {
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		if msg := bytes.TrimSpace(ee.Stderr); len(msg) > 0 {
			return fmt.Errorf("%w: %s", err, msg)
		}
	}
	return err
}
