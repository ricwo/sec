package main

import (
	"reflect"
	"testing"

	"github.com/ricwo/sec/internal/proto"
)

func TestMergeEnvReplaces(t *testing.T) {
	got := mergeEnv([]string{"A=1", "T=stale", "B=2"}, []proto.KV{{Target: "T", Value: "new"}, {Target: "N", Value: "x=y"}})
	want := []string{"A=1", "B=2", "T=new", "N=x=y"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v", got)
	}
}

func TestParseArgs(t *testing.T) {
	p, err := parseArgs([]string{"NAME", "--note", "a b", "-l", "--status=ACTIVE", "--", "cmd", "--note"},
		flag{long: "note", value: true}, flag{long: "status", value: true}, flag{long: "long", short: "l"})
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(p.pos, []string{"NAME"}) || *p.str("note") != "a b" || *p.str("status") != "ACTIVE" || !p.has("long") {
		t.Fatalf("%+v", p)
	}
	if !p.hasRest || !reflect.DeepEqual(p.rest, []string{"cmd", "--note"}) {
		t.Fatalf("rest: %v", p.rest)
	}
	if _, err := parseArgs([]string{"--bogus"}); err == nil {
		t.Fatal("unknown flag accepted")
	}
	if _, err := parseArgs([]string{"--note"}, flag{long: "note", value: true}); err == nil {
		t.Fatal("missing value accepted")
	}
}

func TestRemoteCommandQuotes(t *testing.T) {
	got := remoteCommand("/opt/my sec", "unlock", "--ttl", "8h")
	if got != "'/opt/my sec' unlock --ttl 8h" {
		t.Fatalf("got %q", got)
	}
}

func TestPickByTake(t *testing.T) {
	heads := []proto.VersionInfo{{ID: "new-there", Host: "server"}, {ID: "old-here", Host: "laptop"}}
	// Fresh conflict: one head was here, the other arrived.
	if got := pickByTake(heads, map[string]bool{"old-here": true}, "laptop", "remote"); got != "new-there" {
		t.Fatalf("remote: %q", got)
	}
	if got := pickByTake(heads, map[string]bool{"old-here": true}, "laptop", "local"); got != "old-here" {
		t.Fatalf("local: %q", got)
	}
	// Conflict from an earlier sync: both here, so go by host.
	both := map[string]bool{"new-there": true, "old-here": true}
	if got := pickByTake(heads, both, "laptop", "remote"); got != "new-there" {
		t.Fatalf("remote by host: %q", got)
	}
	if got := pickByTake(heads, both, "laptop", "local"); got != "old-here" {
		t.Fatalf("local by host: %q", got)
	}
}
