package session_test

import (
	"reflect"
	"testing"

	pb "github.com/rossoctl/moca/gen/go/sandbox/v1"
	wexec "github.com/rossoctl/moca/remote-worker/internal/exec"
	"github.com/rossoctl/moca/remote-worker/internal/session"
)

// Exec.drop (aiac-intent #283) reaches the runner's Spec unchanged, and an Exec without one has none.
func TestExecDropReachesTheSpec(t *testing.T) {
	st := newFakeStream()
	r := &scriptedRunner{}
	s := session.New(testConfig(), r)
	serve(t, s, st)
	waitFor(t, "hello", func() bool { return len(st.sent()) >= 1 })

	st.exec(&pb.Exec{ReqId: 1, Command: "ls", WorkspaceKey: "leaf-a", Drop: []string{"customers/acme/**"}})
	st.exec(&pb.Exec{ReqId: 2, Command: "ls", WorkspaceKey: "leaf-a"})
	waitFor(t, "terminal frames", func() bool {
		return terminalFor(st.sent(), 1) != nil && terminalFor(st.sent(), 2) != nil
	})
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.specs) != 2 {
		t.Fatalf("runner ran %d times, want 2", len(r.specs))
	}
	byID := map[uint64]wexec.Spec{r.specs[0].ReqID: r.specs[0], r.specs[1].ReqID: r.specs[1]}
	if got, want := byID[1].Drop, []string{"customers/acme/**"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("Spec.Drop = %v, want %v", got, want)
	}
	if got := byID[2].Drop; got != nil {
		t.Fatalf("an Exec without a drop got Spec.Drop %v", got)
	}
}

// A redelivery that removes something else is a different Exec: its drop is in the fingerprint, and an Exec
// without one fingerprints as it did before the field.
func TestFingerprintSeparatesDrop(t *testing.T) {
	base := &pb.Exec{Command: "ls", TimeoutS: 10}
	acme := &pb.Exec{Command: "ls", TimeoutS: 10, Drop: []string{"customers/acme/**"}}
	if session.Fingerprint(base) == session.Fingerprint(acme) {
		t.Fatal("fingerprint ignores the drop")
	}
	for name, other := range map[string]*pb.Exec{
		"another glob": {Command: "ls", TimeoutS: 10, Drop: []string{"customers/globex/**"}},
		"one more":     {Command: "ls", TimeoutS: 10, Drop: []string{"customers/acme/**", "customers/globex/**"}},
		// The globs are length-prefixed: two globs never fingerprint as one that joins them.
		"split": {Command: "ls", TimeoutS: 10, Drop: []string{"customers/", "acme/**"}},
	} {
		if session.Fingerprint(acme) == session.Fingerprint(other) {
			t.Errorf("fingerprint ignores the drop's %s", name)
		}
	}
	if session.Fingerprint(base) != fp("ls", nil, 10, false) {
		t.Fatal("an Exec without a drop no longer fingerprints as before")
	}
}
