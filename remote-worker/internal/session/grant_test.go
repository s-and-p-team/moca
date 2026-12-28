package session_test

import (
	"reflect"
	"testing"

	pb "github.com/rossoctl/moca/gen/go/sandbox/v1"
	wexec "github.com/rossoctl/moca/remote-worker/internal/exec"
	"github.com/rossoctl/moca/remote-worker/internal/session"
)

// Exec.grant (aiac-intent #281) reaches the runner's Spec field by field, and an Exec without one
// has none.
func TestExecGrantReachesTheSpec(t *testing.T) {
	st := newFakeStream()
	r := &scriptedRunner{}
	s := session.New(testConfig(), r)
	serve(t, s, st)
	waitFor(t, "hello", func() bool { return len(st.sent()) >= 1 })

	st.exec(&pb.Exec{ReqId: 1, Command: "curl", WorkspaceKey: "leaf-a", Grant: []*pb.Grant{{
		Credential: "company-api", Host: "api.example.internal:443", PathPrefix: "/customers/acme/",
		Methods: []string{"GET"},
	}}})
	st.exec(&pb.Exec{ReqId: 2, Command: "curl", WorkspaceKey: "leaf-a"})
	waitFor(t, "terminal frames", func() bool {
		return terminalFor(st.sent(), 1) != nil && terminalFor(st.sent(), 2) != nil
	})
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.specs) != 2 {
		t.Fatalf("runner ran %d times, want 2", len(r.specs))
	}
	byID := map[uint64]wexec.Spec{r.specs[0].ReqID: r.specs[0], r.specs[1].ReqID: r.specs[1]}
	want := []wexec.Grant{{Credential: "company-api", Host: "api.example.internal:443",
		PathPrefix: "/customers/acme/", Methods: []string{"GET"}}}
	if got := byID[1].Grant; !reflect.DeepEqual(got, want) {
		t.Fatalf("Spec.Grant = %+v, want %+v", got, want)
	}
	if got := byID[2].Grant; got != nil {
		t.Fatalf("an Exec without a grant got Spec.Grant %+v", got)
	}
}

// A redelivery that lends something else is a different Exec: its grant is in the fingerprint, and an
// Exec without one fingerprints as it did before the field.
func TestFingerprintSeparatesGrant(t *testing.T) {
	g := func(prefix string, methods ...string) []*pb.Grant {
		return []*pb.Grant{{Credential: "company-api", Host: "api.example.internal:443", PathPrefix: prefix, Methods: methods}}
	}
	base := &pb.Exec{Command: "curl", TimeoutS: 10}
	acme := &pb.Exec{Command: "curl", TimeoutS: 10, Grant: g("/customers/acme/", "GET")}
	if session.Fingerprint(base) == session.Fingerprint(acme) {
		t.Fatal("fingerprint ignores the grant")
	}
	for name, other := range map[string]*pb.Exec{
		"path_prefix": {Command: "curl", TimeoutS: 10, Grant: g("/customers/globex/", "GET")},
		"methods":     {Command: "curl", TimeoutS: 10, Grant: g("/customers/acme/", "GET", "POST")},
	} {
		if session.Fingerprint(acme) == session.Fingerprint(other) {
			t.Errorf("fingerprint ignores the grant's %s", name)
		}
	}
	if session.Fingerprint(base) != fp("curl", nil, 10, false) {
		t.Fatal("an Exec without a grant no longer fingerprints as before")
	}
}
