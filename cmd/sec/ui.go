package main

import (
	"bufio"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"golang.org/x/term"
)

var (
	stderrTTY = term.IsTerminal(int(os.Stderr.Fd()))
	stdoutTTY = term.IsTerminal(int(os.Stdout.Fd()))
	stdinTTY  = term.IsTerminal(int(os.Stdin.Fd()))
	noColor   = os.Getenv("NO_COLOR") != "" || os.Getenv("TERM") == "dumb"
)

func paint(on bool, code, s string) string {
	if !on || noColor {
		return s
	}
	return "\x1b[" + code + "m" + s + "\x1b[0m"
}

// Styles for messages on stderr.
func green(s string) string  { return paint(stderrTTY, "32", s) }
func yellow(s string) string { return paint(stderrTTY, "33", s) }
func red(s string) string    { return paint(stderrTTY, "31", s) }
func dim(s string) string    { return paint(stderrTTY, "2", s) }
func bold(s string) string   { return paint(stderrTTY, "1", s) }

// say prints a message for the person at the terminal, on stderr so it never
// mixes with values on stdout.
func say(format string, args ...any) { fmt.Fprintf(os.Stderr, format+"\n", args...) }

func warn(msg string) { fmt.Fprintln(os.Stderr, yellow("sec: "+msg)) }

func warnAll(ws []string) {
	for _, w := range ws {
		warn(w)
	}
}

// tty opens the controlling terminal, so prompts work even when stdin and
// stdout are redirected.
func tty() (*os.File, error) {
	f, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		return nil, errors.New("no terminal to ask on")
	}
	return f, nil
}

// readSecret asks for a hidden value on the terminal.
func readSecret(prompt string) (string, error) {
	t, err := tty()
	if err != nil {
		return "", err
	}
	defer t.Close()
	fmt.Fprint(t, prompt)
	b, err := term.ReadPassword(int(t.Fd()))
	fmt.Fprintln(t)
	if err != nil {
		return "", err
	}
	return string(b), nil
}

// ask asks a question on the terminal and returns the trimmed answer.
func ask(prompt string) (string, error) {
	t, err := tty()
	if err != nil {
		return "", err
	}
	defer t.Close()
	fmt.Fprint(t, prompt)
	line, err := bufio.NewReader(t).ReadString('\n')
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(line), nil
}

// confirm asks a yes/no question; an empty answer means def.
func confirm(prompt string, def bool) bool {
	hint := " [y/N] "
	if def {
		hint = " [Y/n] "
	}
	a, err := ask(prompt + hint)
	if err != nil {
		return false
	}
	switch strings.ToLower(a) {
	case "":
		return def
	case "y", "yes":
		return true
	}
	return false
}

// interactive reports whether a person is at a terminal to answer questions.
func interactive() bool {
	if !stderrTTY {
		return false
	}
	t, err := tty()
	if err != nil {
		return false
	}
	t.Close()
	return true
}

// ago describes a past time briefly: "3m ago", "2026-10-01".
func ago(rfc string) string {
	t, err := time.Parse(time.RFC3339Nano, rfc)
	if err != nil {
		return rfc
	}
	d := time.Since(t)
	switch {
	case d < time.Minute:
		return "just now"
	case d < time.Hour:
		return fmt.Sprintf("%dm ago", int(d.Minutes()))
	case d < 24*time.Hour:
		return fmt.Sprintf("%dh ago", int(d.Hours()))
	case d < 14*24*time.Hour:
		return fmt.Sprintf("%dd ago", int(d.Hours()/24))
	}
	return t.Local().Format("2006-01-02")
}

func localTime(rfc string) string {
	t, err := time.Parse(time.RFC3339Nano, rfc)
	if err != nil {
		return rfc
	}
	return t.Local().Format("2006-01-02 15:04")
}

func plural(n int, one, many string) string {
	if n == 1 {
		return fmt.Sprintf("%d %s", n, one)
	}
	return fmt.Sprintf("%d %s", n, many)
}

// shellQuote quotes s for POSIX shells when it needs quoting.
func shellQuote(s string) string {
	if s != "" && strings.Trim(s, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_@%+=:,./-") == "" {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'"'"'`) + "'"
}
