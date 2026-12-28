package guestagent

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A drop (aiac-intent #283) names workspace-relative globs only: anything that could name the workspace itself or
// a path outside it is refused before anything is removed.
func TestCheckDropRefusesWhatIsNotUnderTheWorkspace(t *testing.T) {
	for _, ok := range [][]string{{"customers/acme/**"}, {"customers/*/export.csv", "**/*.pem"}, {"notes/"}} {
		if err := checkDrop(ok); err != nil {
			t.Errorf("checkDrop(%q) = %v, want nil", ok, err)
		}
	}
	for _, bad := range []string{"", "/etc/**", "../outside/**", "customers/../../x", "./customers/**", "customers//acme", "customers/[acme"} {
		if err := checkDrop([]string{"customers/globex/**", bad}); err == nil {
			t.Errorf("checkDrop(%q) = nil, want a refusal", bad)
		}
	}
}

// The walk goes into a folder only when a pattern can match something in it.
func TestDropMayMatchBelow(t *testing.T) {
	pats := []string{"customers/acme/**", "deploy/*.pem"}
	for rel, want := range map[string]bool{
		"customers":        true,
		"customers/acme":   true,
		"customers/globex": false,
		"deploy":           true,
		"deploy/keys":      false,
		"src":              false,
	} {
		if got := dropMayMatchBelow(pats, rel); got != want {
			t.Errorf("dropMayMatchBelow(%q) = %v, want %v", rel, got, want)
		}
	}
	if !dropMayMatchBelow([]string{"**/*.csv"}, "a/b/c") {
		t.Error("a leading ** can match below any folder")
	}
}

// A drop that fails fails the request, and its command never runs.
func TestAFailedDropRunsNoCommand(t *testing.T) {
	a := newTestAgent(t)
	marker := filepath.Join(t.TempDir(), "ran")
	_, _, _, errMsg := drive(t, a, Request{Command: "touch " + marker, Drop: []string{"../outside/**"}, CapBytes: 1 << 20}, nil)
	if !strings.HasPrefix(errMsg, "guest-agent: drop: ") {
		t.Fatalf("error %q, want the drop's refusal", errMsg)
	}
	if _, err := os.Stat(marker); err == nil {
		t.Fatal("the command ran after its drop failed")
	}
	// The agent still serves the next request.
	if out, _, end, errMsg := drive(t, a, Request{Command: "echo ok", CapBytes: 1 << 20}, nil); errMsg != "" || end.ExitCode != 0 || out != "ok\n" {
		t.Fatalf("after a failed drop: stdout %q, end %+v, err %q", out, end, errMsg)
	}
}
