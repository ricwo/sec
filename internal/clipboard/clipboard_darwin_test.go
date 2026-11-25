package clipboard

import (
	"os"
	"os/exec"
	"strings"
	"testing"
)

// This uses the real clipboard, so it runs only where nobody is using it.
func TestClipboard(t *testing.T) {
	if os.Getenv("CI") == "" {
		t.Skip("would overwrite your clipboard; set CI=1 to run it")
	}
	types := func() string {
		out, err := exec.Command(osascript, "-l", "JavaScript", "-e",
			`ObjC.import('AppKit'); ObjC.deepUnwrap($.NSPasteboard.generalPasteboard.types).join(' ')`).Output()
		if err != nil {
			t.Fatal(err)
		}
		return string(out)
	}
	c, err := Write("made-up-välue")
	if err != nil {
		t.Fatal(err)
	}
	if got, err := Read(); err != nil || got != "made-up-välue" {
		t.Fatalf("read back %q, %v", got, err)
	}
	if ts := types(); !strings.Contains(ts, "org.nspasteboard.ConcealedType") {
		t.Fatalf("not marked as concealed: %s", ts)
	}
	if err := c.Clear(); err != nil {
		t.Fatal(err)
	}
	if got, err := Read(); err != ErrEmpty {
		t.Fatalf("after Clear: %q, %v", got, err)
	}

	// Something copied since is left alone.
	c, err = Write("first")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Write("second"); err != nil {
		t.Fatal(err)
	}
	if err := c.Clear(); err != nil {
		t.Fatal(err)
	}
	if got, _ := Read(); got != "second" {
		t.Fatalf("Clear removed what was copied later: %q", got)
	}
}
