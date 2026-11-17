package legacy

import (
	"reflect"
	"testing"
)

func TestParseAnnotated(t *testing.T) {
	text := `# Central secrets file.
#
# ACTIVE        the provider accepted the key

# ===== openai =====

# ACTIVE (200) | in: app/.env, other/.env
OPENAI_API_KEY=sk-abc
OPENAI_ORG=org-1
# INACTIVE (401) | rotated
# OPENAI_API_KEY__2=sk-old

# ===== not tested =====

# UNTESTED no safe test
PASSWORD='p a#ss'
plain=value # trailing comment
QUOTED="a\nb \"c\""
EMPTY=
# just a comment about the next one
NOTED=1
not a variable line
`
	res, err := Parse(text)
	if err != nil {
		t.Fatal(err)
	}
	want := []Entry{
		{Name: "OPENAI_API_KEY", Value: "sk-abc", Section: "openai", Status: "ACTIVE", Note: "(200) | in: app/.env, other/.env", Line: 8},
		{Name: "OPENAI_ORG", Value: "org-1", Section: "openai", Status: "ACTIVE", Note: "(200) | in: app/.env, other/.env", Line: 9},
		{Name: "OPENAI_API_KEY__2", Value: "sk-old", Section: "openai", Status: "INACTIVE", Note: "(401) | rotated", Commented: true, Line: 11},
		{Name: "PASSWORD", Value: "p a#ss", Section: "not tested", Status: "UNTESTED", Note: "no safe test", Line: 16},
		{Name: "plain", Value: "value", Section: "not tested", Status: "UNTESTED", Note: "no safe test", Line: 17},
		{Name: "QUOTED", Value: "a\nb \"c\"", Section: "not tested", Status: "UNTESTED", Note: "no safe test", Line: 18},
		{Name: "EMPTY", Value: "", Section: "not tested", Status: "UNTESTED", Note: "no safe test", Line: 19},
		{Name: "NOTED", Value: "1", Section: "not tested", Note: "just a comment about the next one", Line: 21},
	}
	if !reflect.DeepEqual(res.Entries, want) {
		for i := range res.Entries {
			t.Logf("got  %+v", res.Entries[i])
		}
		t.Fatal("entries differ")
	}
	if !reflect.DeepEqual(res.Skipped, []int{22}) {
		t.Fatalf("skipped: %v", res.Skipped)
	}
}

func TestMultilineQuoted(t *testing.T) {
	res, err := Parse("KEY=\"line1\nline2\"\nNEXT='x'\n# OLD='a\n# b'\n")
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Entries) != 3 || res.Entries[0].Value != "line1\nline2" || res.Entries[1].Value != "x" || res.Entries[2].Value != "a\nb" {
		t.Fatalf("%+v", res.Entries)
	}
}

func TestDuplicateIsError(t *testing.T) {
	if _, err := Parse("A=1\nA=2\n"); err == nil {
		t.Fatal("duplicate accepted")
	}
}

func TestExportAndSpaces(t *testing.T) {
	res, err := Parse("export A = 1\nB=  two  \n")
	if err != nil {
		t.Fatal(err)
	}
	if res.Entries[0].Name != "A" || res.Entries[0].Value != "1" || res.Entries[1].Value != "two" {
		t.Fatalf("%+v", res.Entries)
	}
}

func TestUnterminatedQuote(t *testing.T) {
	if _, err := Parse("A='open\n"); err == nil {
		t.Fatal("unterminated quote accepted")
	}
}

func TestCommentedCopyOfLiveVariable(t *testing.T) {
	res, err := Parse("# DATABASE_URL=postgres://old\nDATABASE_URL=postgres://new\n# DATABASE_URL=postgres://older\n")
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Entries) != 1 || res.Entries[0].Value != "postgres://new" || res.Entries[0].Commented {
		t.Fatalf("%+v", res.Entries)
	}
}
