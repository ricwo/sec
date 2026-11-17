package agent

import (
	"testing"

	"github.com/ricwo/sec/internal/procinfo"
)

func TestClaudeCodeVerified(t *testing.T) {
	env := map[string]string{
		"AI_AGENT":               "claude-code_2-1-326_agent",
		"CLAUDECODE":             "1",
		"CLAUDE_CODE_SESSION_ID": "4de8497a-b4a4-4a17-9476-8deed7d64178",
		"CLAUDE_PID":             "100",
		"HERDR_PANE_ID":          "p7",
	}
	parents := []procinfo.Proc{
		{PID: 200, Comm: "zsh", Exe: "/usr/bin/zsh"},
		{PID: 100, Comm: "claude", Exe: "/home/u/.local/share/claude/versions/2.1.326"},
	}
	got := Detect(env, parents)
	want := Info{Name: "claude-code", Version: "2.1.326", Session: env["CLAUDE_CODE_SESSION_ID"], PID: 100, Verified: true, Pane: "herdr:p7"}
	if got != want {
		t.Fatalf("got %+v", got)
	}
	if got.Label() != "claude-code 4de8497a" {
		t.Fatalf("label %q", got.Label())
	}
}

func TestClaimWithoutAgentProcessIsUnverified(t *testing.T) {
	env := map[string]string{"CLAUDECODE": "1", "CLAUDE_PID": "100"}
	got := Detect(env, []procinfo.Proc{{PID: 200, Comm: "bash"}})
	if got.Name != "claude-code" || got.Verified {
		t.Fatalf("got %+v", got)
	}
	// A claude process with a different pid than claimed does not verify either.
	got = Detect(env, []procinfo.Proc{{PID: 300, Comm: "claude", Exe: "/usr/bin/claude"}})
	if got.Verified {
		t.Fatal("verified against the wrong pid")
	}
	// Nor does a process that only calls itself claude.
	got = Detect(env, []procinfo.Proc{{PID: 100, Comm: "claude", Exe: "/usr/bin/bash"}})
	if got.Verified {
		t.Fatal("verified by process name alone")
	}
}

func TestCodexAndPi(t *testing.T) {
	got := Detect(map[string]string{"CODEX_THREAD_ID": "t1"}, []procinfo.Proc{{PID: 5, Comm: "codex", Exe: "/usr/local/bin/codex"}})
	if got.Name != "codex" || got.Session != "t1" || !got.Verified {
		t.Fatalf("codex: %+v", got)
	}
	got = Detect(map[string]string{"AI_AGENT": "pi", "PI_CODING_AGENT": "true", "PI_SESSION_ID": "s"}, nil)
	if got.Name != "pi" || got.Session != "s" || got.Verified {
		t.Fatalf("pi: %+v", got)
	}
}

func TestUnknownAgentAndNone(t *testing.T) {
	if got := Detect(map[string]string{"AI_AGENT": "newtool_1_agent"}, nil); got.Name != "newtool_1_agent" {
		t.Fatalf("got %+v", got)
	}
	if got := Detect(map[string]string{}, nil); got.Name != "" || got.Label() != "" {
		t.Fatalf("got %+v", got)
	}
}
