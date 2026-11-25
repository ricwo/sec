package main

import (
	"bufio"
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
	signal.Notify(sigs, os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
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
	if len(value) > 1<<20 {
		return errors.New("the clipboard holds more than a secret; sec stores keys and tokens, not files")
	}
	if n := describeClip(value).Chars; n != want {
		return fmt.Errorf("the clipboard changed: it now holds %s. Check and try again", plural(n, "character", "characters"))
	}
	_, err = client.Do(d, &proto.Request{
		Op: proto.OpAdd, Name: *p.str("paste"), Value: &value, Replace: p.has("replace"),
		Note: p.str("note"), Section: p.str("section"), Status: p.str("status"), Reason: "pasted in sec ui",
	})
	return err
}

// self runs this sec binary with args and returns its first line of output. A
// process that is still running then (a copy waiting to clear the clipboard) is
// left to finish.
func (s *uiServer) self(args ...string) (string, error) {
	exe, err := os.Executable()
	if err != nil {
		return "", err
	}
	cmd := exec.CommandContext(s.ctx, exe, args...)
	cmd.Cancel = func() error { return cmd.Process.Signal(syscall.SIGTERM) }
	var stderr strings.Builder
	cmd.Stderr = &stderr
	out, err := cmd.StdoutPipe()
	if err != nil {
		return "", err
	}
	if err := cmd.Start(); err != nil {
		return "", err
	}
	line, _ := bufio.NewReader(out).ReadString('\n')
	if line != "" {
		s.children.Add(1)
		go func() {
			defer s.children.Done()
			cmd.Wait()
		}()
		return line, nil
	}
	err = cmd.Wait()
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		msg := strings.TrimPrefix(strings.TrimSpace(stderr.String()), "sec: ")
		return "", &exitError{code: ee.ExitCode(), msg: msg}
	}
	return "", err
}

func (s *uiServer) clip(args ...string) (*clipInfo, error) {
	line, err := s.self(append([]string{"ui"}, args...)...)
	if err != nil {
		return nil, err
	}
	var info clipInfo
	if line == "" {
		return nil, nil
	}
	if err := json.Unmarshal([]byte(line), &info); err != nil {
		return nil, err
	}
	return &info, nil
}
