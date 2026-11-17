// Package agent works out which coding agent, if any, a request came from.
//
// Agents mark the commands they run with environment variables (Claude Code sets
// CLAUDECODE and CLAUDE_CODE_SESSION_ID, Codex sets CODEX_THREAD_ID, pi sets
// PI_CODING_AGENT, and several set AI_AGENT). Any process can set these, so a
// claim is only marked verified when the agent's own process is among the
// caller's parents. Even then it is attribution, not authentication: code an
// agent runs, including malware from a package install, has the same parents.
package agent

import (
	"path/filepath"
	"strconv"
	"strings"

	"github.com/ricwo/sec/internal/procinfo"
)

// EnvKeys are the only environment variables sec reads from a caller. Agent
// tokens that share the environment, such as CLAUDE_CODE_MESSAGING_TOKEN, are
// deliberately not on the list.
var EnvKeys = []string{
	"AI_AGENT",
	"CLAUDECODE", "CLAUDE_CODE_SESSION_ID", "CLAUDE_PID", "CLAUDE_CODE_ENTRYPOINT",
	"CODEX_THREAD_ID", "CODEX_SESSION_ID", "CODEX_SANDBOX",
	"PI_CODING_AGENT", "PI_SESSION_ID",
	"GEMINI_CLI", "CURSOR_AGENT", "OPENCODE",
	"HERDR_PANE_ID", "TMUX_PANE", "TERM_PROGRAM", "SSH_CONNECTION",
	"SEC_REASON",
}

// Info describes the agent behind a request.
type Info struct {
	Name     string `json:"name,omitempty"`
	Version  string `json:"version,omitempty"`
	Session  string `json:"session,omitempty"`
	PID      int    `json:"pid,omitempty"`
	Verified bool   `json:"verified,omitempty"`
	Pane     string `json:"pane,omitempty"`
}

// Label is a short description for history and logs, empty for no agent.
func (i Info) Label() string {
	if i.Name == "" {
		return ""
	}
	if i.Session != "" {
		s := i.Session
		if len(s) > 8 {
			s = s[:8]
		}
		return i.Name + " " + s
	}
	return i.Name
}

type rule struct {
	name    string
	match   func(env map[string]string) bool
	session []string
	pidEnv  string
	procs   []string // process names that confirm the claim
}

var rules = []rule{
	{
		name: "claude-code",
		match: func(e map[string]string) bool {
			return e["CLAUDECODE"] != "" || e["CLAUDE_CODE_SESSION_ID"] != "" || strings.HasPrefix(e["AI_AGENT"], "claude-code")
		},
		session: []string{"CLAUDE_CODE_SESSION_ID"},
		pidEnv:  "CLAUDE_PID",
		procs:   []string{"claude"},
	},
	{
		name: "codex",
		match: func(e map[string]string) bool {
			return e["CODEX_THREAD_ID"] != "" || e["CODEX_SESSION_ID"] != "" || e["CODEX_SANDBOX"] != "" || strings.HasPrefix(e["AI_AGENT"], "codex")
		},
		session: []string{"CODEX_THREAD_ID", "CODEX_SESSION_ID"},
		procs:   []string{"codex"},
	},
	{
		name:    "pi",
		match:   func(e map[string]string) bool { return e["PI_CODING_AGENT"] != "" || e["AI_AGENT"] == "pi" },
		session: []string{"PI_SESSION_ID"},
		procs:   []string{"pi"},
	},
	{name: "gemini-cli", match: func(e map[string]string) bool { return e["GEMINI_CLI"] != "" }, procs: []string{"gemini"}},
	{name: "cursor", match: func(e map[string]string) bool { return e["CURSOR_AGENT"] != "" }, procs: []string{"cursor-agent", "cursor"}},
	{name: "opencode", match: func(e map[string]string) bool { return e["OPENCODE"] != "" }, procs: []string{"opencode"}},
}

// Detect identifies the agent from the caller's environment and parents.
func Detect(env map[string]string, parents []procinfo.Proc) Info {
	var info Info
	switch {
	case env["HERDR_PANE_ID"] != "":
		info.Pane = "herdr:" + env["HERDR_PANE_ID"]
	case env["TMUX_PANE"] != "":
		info.Pane = "tmux:" + env["TMUX_PANE"]
	}
	for _, r := range rules {
		if !r.match(env) {
			continue
		}
		info.Name = r.name
		info.Version = version(env["AI_AGENT"], r.name)
		for _, k := range r.session {
			if v := env[k]; v != "" {
				info.Session = v
				break
			}
		}
		if r.pidEnv != "" {
			info.PID, _ = strconv.Atoi(env[r.pidEnv])
		}
		for _, p := range parents {
			if (info.PID == 0 || p.PID == info.PID) && isProc(p, r.procs) {
				info.Verified, info.PID = true, p.PID
				break
			}
		}
		return info
	}
	// No claim in the environment (it may be unreadable): a known agent among
	// the parents still names one, without a session.
	for _, r := range rules {
		for _, p := range parents {
			if isProc(p, r.procs) {
				info.Name, info.PID, info.Verified = r.name, p.PID, true
				return info
			}
		}
	}
	if a := strings.TrimSpace(env["AI_AGENT"]); a != "" {
		if len(a) > 40 {
			a = a[:40]
		}
		info.Name = a
	}
	return info
}

// isProc reports whether p runs one of the named agents. It goes by the
// executable the kernel reports, never the process name, which any program
// can choose (a symlink named "claude" to a shell, say).
func isProc(p procinfo.Proc, names []string) bool {
	if p.Exe == "" {
		return false
	}
	exe := filepath.Base(strings.TrimSuffix(p.Exe, " (deleted)"))
	for _, n := range names {
		if exe == n || strings.HasPrefix(exe, n+"-") {
			return true
		}
		// Claude Code installs versioned binaries (…/claude/versions/2.1.326),
		// so the executable's directory names the agent.
		if strings.Contains(p.Exe, "/"+n+"/versions/") {
			return true
		}
	}
	return false
}

// version extracts a version from AI_AGENT values like "claude-code_2-1-326_agent".
func version(aiAgent, name string) string {
	rest, ok := strings.CutPrefix(aiAgent, name+"_")
	if !ok {
		return ""
	}
	v, _, _ := strings.Cut(rest, "_")
	return strings.ReplaceAll(v, "-", ".")
}
