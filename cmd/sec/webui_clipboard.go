package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unicode/utf8"

	"github.com/ricwo/sec/internal/client"
	"github.com/ricwo/sec/internal/clipboard"
	"github.com/ricwo/sec/internal/paths"
	"github.com/ricwo/sec/internal/proto"
)

// clipInfo describes the clipboard without showing what is on it.
type clipInfo struct {
	Chars     int  `json:"chars"`
	Lines     int  `json:"lines"`
	Concealed bool `json:"concealed,omitempty"`
	// ClearAfter is how many seconds a copied value stays.
	ClearAfter int `json:"clear_after,omitempty"`
}

func describeClip(value string) clipInfo {
	return clipInfo{Chars: utf8.RuneCountInString(value), Lines: strings.Count(value, "\n") + 1}
}

// uiCopy is `sec ui --copy NAME`: it puts a value on the clipboard, reports on
// stdout, and takes the value off again after a while, or at once when told to
// stop (which Ctrl-C in `sec ui` does).
func uiCopy(d paths.Dirs, name string, clearAfter time.Duration) error {
	sigs := make(chan os.Signal, 1)
	// SIGPIPE: sec ui is gone before it read the report.
	signal.Notify(sigs, os.Interrupt, syscall.SIGTERM, syscall.SIGHUP, syscall.SIGPIPE)
	resp, err := client.Do(d, &proto.Request{Op: proto.OpGet, Specs: []string{name}, Reason: "copied in sec ui"})
	if err != nil {
		return err
	}
	warnAll(resp.Warnings)
	info := describeClip(resp.Values[0].Value)
	c, err := clipboard.Write(resp.Values[0].Value)
	if err != nil {
		return err
	}
	resp = nil
	info.Concealed, info.ClearAfter = c.Concealed, int(clearAfter.Seconds())
	json.NewEncoder(os.Stdout).Encode(info)
	os.Stdout.Close()
	select {
	case <-sigs:
	case <-time.After(clearAfter):
	}
	return c.Clear()
}

// uiPeek is `sec ui --peek`: the size of what is on the clipboard.
func uiPeek() error {
	value, err := clipboard.Read()
	if err != nil {
		return err
	}
	return json.NewEncoder(os.Stdout).Encode(describeClip(value))
}

// uiPaste is `sec ui --paste NAME --chars N`: it stores what is on the
// clipboard, if that is still the N characters the user was told about.
func uiPaste(d paths.Dirs, p *parsed) error {
	want, err := strconv.Atoi(strOr(p.str("chars"), ""))
	if err != nil {
		return errors.New("--paste needs --chars")
	}
	value, err := clipboard.Read()
	if err != nil {
		return err
	}
	if len(value) > maxValue {
		return errValueTooLarge
	}
	info := describeClip(value)
	if info.Chars != want {
		return fmt.Errorf("the clipboard changed: it now holds %s. Check and try again", plural(info.Chars, "character", "characters"))
	}
	_, err = client.Do(d, &proto.Request{
		Op: proto.OpAdd, Name: *p.str("paste"), Value: &value, Replace: p.has("replace"),
		Note: p.str("note"), Section: p.str("section"), Status: p.str("status"), Reason: "pasted in sec ui",
	})
	if err != nil {
		return err
	}
	return json.NewEncoder(os.Stdout).Encode(info)
}

// clip runs `sec ui` with args, one of the modes above, and returns what it
// reports. A process that is still running then (a copy waiting to clear the
// clipboard) is left to finish.
func (s *uiServer) clip(args ...string) (*clipInfo, error) {
	exe, err := os.Executable()
	if err != nil {
		return nil, err
	}
	cmd := exec.CommandContext(s.ctx, exe, append([]string{"ui"}, args...)...)
	cmd.Cancel = func() error { return cmd.Process.Signal(syscall.SIGTERM) }
	var stderr strings.Builder
	cmd.Stderr = &stderr
	out, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	s.children.Add(1)
	if err := cmd.Start(); err != nil {
		s.children.Done()
		return nil, err
	}
	var info clipInfo
	badReport := json.NewDecoder(out).Decode(&info)
	if badReport == nil {
		go func() {
			defer s.children.Done()
			cmd.Wait()
		}()
		return &info, nil
	}
	defer s.children.Done()
	err = cmd.Wait()
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		msg := strings.TrimPrefix(strings.TrimSpace(stderr.String()), "sec: ")
		return nil, &exitError{code: ee.ExitCode(), msg: msg}
	}
	if err == nil {
		err = badReport
	}
	return nil, err
}
