package egress

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
)

// The filtered policy (aiac-intent #281): credentials from the host store (contract C3), lent per call by the
// VM's current grant (contract C4).

const filteredHost = "api.example.internal"

// writeStore writes a C3 store for session sid under root: .env brokered (COMPANY_API_TOKEN), the deploy key
// blocked. hostPort is the company-api credential's host as the owner's setting names it. A "deploy"
// credential pointing at the blocked file is listed too, which C3 says never happens: the policy must not
// lend it all the same.
func writeStore(t *testing.T, root, sid, hostPort string) {
	t.Helper()
	dir := filepath.Join(root, sid)
	if err := os.MkdirAll(filepath.Join(dir, "files", "deploy"), 0o700); err != nil {
		t.Fatal(err)
	}
	m := map[string]any{
		"files": []map[string]string{
			{"path": ".env", "outcome": "brokered", "kind": "env"},
			{"path": "deploy/deploy_key.pem", "outcome": "blocked", "kind": "file"},
		},
		"credentials": map[string]map[string]string{
			"company-api": {"file": ".env", "key": "COMPANY_API_TOKEN", "host": hostPort, "header": "Authorization", "scheme": "Bearer"},
			"deploy":      {"file": "deploy/deploy_key.pem", "key": "KEY", "host": hostPort, "header": "Authorization", "scheme": "Bearer"},
		},
	}
	b, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	for p, body := range map[string]string{
		"manifest.json":               string(b),
		"files/.env":                  "OTHER=1\nCOMPANY_API_TOKEN=real-token\n",
		"files/deploy/deploy_key.pem": "KEY=never-lent\n",
	} {
		if err := os.WriteFile(filepath.Join(dir, p), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

// grantTable stands in for the proxy's per-VM grants.
type grantTable struct {
	mu sync.Mutex
	g  map[string][]Grant
}

func (gt *grantTable) set(vm string, g []Grant) { gt.mu.Lock(); gt.g[vm] = g; gt.mu.Unlock() }
func (gt *grantTable) get(vm string) []Grant    { gt.mu.Lock(); defer gt.mu.Unlock(); return gt.g[vm] }

func filteredFixture(t *testing.T) (*FilteredCredentials, *grantTable) {
	t.Helper()
	root := t.TempDir()
	writeStore(t, root, "run-a", filteredHost+":443")
	f, err := NewFilteredCredentials(root)
	if err != nil {
		t.Fatal(err)
	}
	gt := &grantTable{g: map[string][]Grant{}}
	f.bindGrants(gt.get)
	return f, gt
}

func acmeGrant() Grant {
	return Grant{Credential: "company-api", Host: filteredHost + ":443", PathPrefix: "/customers/acme/", Methods: []string{"GET"}}
}

var runA = Caller{VMID: "vm-1", SessionID: "run-a"}

func TestFilteredLendsAGrantedCredential(t *testing.T) {
	f, gt := filteredFixture(t)
	gt.set("vm-1", []Grant{acmeGrant()})
	got, err := f.Lookup(context.Background(), runA, filteredHost)
	if err != nil {
		t.Fatal(err)
	}
	want := []Credential{{Name: "company-api", PathPrefix: "/customers/acme/", Port: 443,
		Headers: []Header{{Name: "Authorization", Value: "Bearer real-token"}}, Methods: []string{"GET"}}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v, want %+v", got, want)
	}
}

func TestFilteredLendsNothingWithoutAMatchingGrant(t *testing.T) {
	cases := map[string]struct {
		grant []Grant
		host  string
	}{
		"no grant":                 {nil, filteredHost},
		"another host":             {[]Grant{acmeGrant()}, "evil.example"},
		"another port":             {[]Grant{{Credential: "company-api", Host: filteredHost + ":8443", PathPrefix: "/", Methods: []string{"GET"}}}, filteredHost},
		"no methods":               {[]Grant{{Credential: "company-api", Host: filteredHost, PathPrefix: "/"}}, filteredHost},
		"a relative path prefix":   {[]Grant{{Credential: "company-api", Host: filteredHost, PathPrefix: "customers", Methods: []string{"GET"}}}, filteredHost},
		"a credential not stored":  {[]Grant{{Credential: "other-api", Host: filteredHost, PathPrefix: "/", Methods: []string{"GET"}}}, filteredHost},
		"a blocked file":           {[]Grant{{Credential: "deploy", Host: filteredHost, PathPrefix: "/", Methods: []string{"GET"}}}, filteredHost},
		"another VM's grant":       {nil, filteredHost},
		"a grant for another host": {[]Grant{{Credential: "company-api", Host: "other.example:443", PathPrefix: "/", Methods: []string{"GET"}}}, filteredHost},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			f, gt := filteredFixture(t)
			gt.set("vm-1", tc.grant)
			caller := runA
			if name == "another VM's grant" {
				// vm-1 holds the grant; vm-2, of the same run, asks.
				gt.set("vm-1", []Grant{acmeGrant()})
				caller = Caller{VMID: "vm-2", SessionID: "run-a"}
			}
			got, err := f.Lookup(context.Background(), caller, tc.host)
			if err != nil || len(got) != 0 {
				t.Fatalf("got %+v, %v; want nothing", got, err)
			}
		})
	}
}

// The owner's setting names the host a credential may go to: a grant for another one lends nothing.
func TestFilteredLendsOnlyToTheManifestsHost(t *testing.T) {
	root := t.TempDir()
	writeStore(t, root, "run-a", "other.example.internal:443")
	f, _ := NewFilteredCredentials(root)
	gt := &grantTable{g: map[string][]Grant{"vm-1": {acmeGrant()}}}
	f.bindGrants(gt.get)
	if got, err := f.Lookup(context.Background(), runA, filteredHost); err != nil || len(got) != 0 {
		t.Fatalf("got %+v, %v; want nothing", got, err)
	}
}

// Nothing is cached: the grant is read on every Lookup, so a cleared one lends nothing at the next.
func TestFilteredDoesNotOutliveTheGrant(t *testing.T) {
	f, gt := filteredFixture(t)
	gt.set("vm-1", []Grant{acmeGrant()})
	if got, _ := f.Lookup(context.Background(), runA, filteredHost); len(got) != 1 {
		t.Fatalf("granted lookup got %+v", got)
	}
	gt.set("vm-1", nil)
	if got, err := f.Lookup(context.Background(), runA, filteredHost); err != nil || len(got) != 0 {
		t.Fatalf("after the clear: %+v, %v", got, err)
	}
	gt.set("vm-1", []Grant{{Credential: "company-api", Host: filteredHost, PathPrefix: "/api/issues", Methods: []string{"POST"}}})
	got, _ := f.Lookup(context.Background(), runA, filteredHost)
	if len(got) != 1 || got[0].PathPrefix != "/api/issues" || !reflect.DeepEqual(got[0].Methods, []string{"POST"}) {
		t.Fatalf("the next grant's lookup got %+v", got)
	}
}

// A grant the store cannot answer is credential_unavailable (an error), never a path out of the root.
func TestFilteredStoreErrors(t *testing.T) {
	f, gt := filteredFixture(t)
	gt.set("vm-1", []Grant{acmeGrant()})
	for _, sid := range []string{"run-missing", "..", "../run-a", ""} {
		if got, err := f.Lookup(context.Background(), Caller{VMID: "vm-1", SessionID: sid}, filteredHost); err == nil {
			t.Errorf("session %q: got %+v, want an error", sid, got)
		} else if strings.Contains(err.Error(), "real-token") {
			t.Errorf("session %q: the error carries the value", sid)
		}
	}
}

func TestEnvValueForms(t *testing.T) {
	p := filepath.Join(t.TempDir(), "e")
	os.WriteFile(p, []byte("# c\nexport A=\"q v\"\nB='x'\n  C = plain \nAB=no\n"), 0o600)
	for k, want := range map[string]string{"A": "q v", "B": "x", "C": "plain", "D": ""} {
		if got, err := envValue(p, k); err != nil || got != want {
			t.Errorf("%s: %q, %v; want %q", k, got, err, want)
		}
	}
}

// Through the proxy: Rebind sets the VM's grant, and the interceptor puts the stored token into the granted
// requests only; another path, another method and the next request after the clear get none of it.
func TestFilteredThroughTheProxy(t *testing.T) {
	root := t.TempDir()
	f, err := NewFilteredCredentials(root)
	if err != nil {
		t.Fatal(err)
	}
	e := newICEnv(t, icOpts{mod: func(c *Config) { c.Credentials = f }})
	hp := fmt.Sprintf("up.test:%d", e.up.port)
	writeStore(t, root, "run-a", hp)
	standIn := "Authorization: Bearer stand-in"
	upAuth := func() string { return e.up.last(t).Header.Get("Authorization") }

	if err := e.h.p.Rebind("vm-1", []Grant{{Credential: "company-api", Host: hp, PathPrefix: "/customers/acme/", Methods: []string{"GET"}}}); err != nil {
		t.Fatal(err)
	}
	g := e.open()
	if resp, _ := e.get(g, "/customers/acme/export", standIn); resp.StatusCode != 200 || upAuth() != "Bearer real-token" {
		t.Fatalf("granted request: %d, upstream Authorization %q", resp.StatusCode, upAuth())
	}
	if resp, _ := e.get(g, "/customers/globex/export", standIn); resp.StatusCode != 200 || upAuth() != "Bearer stand-in" {
		t.Fatalf("another customer: %d, upstream Authorization %q", resp.StatusCode, upAuth())
	}
	g.raw(e.reqLine("POST", "/customers/acme/export", standIn, "Content-Length: 0"))
	if resp, _ := g.readResp(); resp.StatusCode != 200 || upAuth() != "Bearer stand-in" {
		t.Fatalf("a method the grant leaves out: %d, upstream Authorization %q", resp.StatusCode, upAuth())
	}
	e.h.sink.waitEvent(t, DecisionCredentialInjected)

	// The call ends: the grant is cleared, and the conn that carried it cannot use it again.
	if err := e.h.p.Rebind("vm-1", nil); err != nil {
		t.Fatal(err)
	}
	n := e.up.count()
	resp, body := e.get(g, "/customers/acme/export", standIn)
	if resp.StatusCode != 401 || !strings.Contains(body, "credential_revoked") || e.up.count() != n {
		t.Fatalf("after the clear: %d %q, upstream saw %d more", resp.StatusCode, body, e.up.count()-n)
	}
	if strings.Contains(e.h.sink.jsonText(), "real-token") {
		t.Fatal("the audit carries the token")
	}
}

// Rebind of a VM the proxy does not serve is refused; a cleared VM's grant reads nil.
func TestProxyRebind(t *testing.T) {
	h := newHarness(t, "up.test:443", nil)
	if err := h.p.Rebind("vm-9", []Grant{acmeGrant()}); err == nil {
		t.Fatal("Rebind of an unregistered VM was accepted")
	}
	h.register("vm-1", "run-a")
	in := []Grant{acmeGrant()}
	if err := h.p.Rebind("vm-1", in); err != nil {
		t.Fatal(err)
	}
	in[0].Methods[0] = "DELETE" // the proxy keeps its own copy
	if got := h.p.currentGrant("vm-1"); len(got) != 1 || got[0].Methods[0] != "GET" {
		t.Fatalf("current grant %+v", got)
	}
	if err := h.p.Rebind("vm-1", nil); err != nil {
		t.Fatal(err)
	}
	if got := h.p.currentGrant("vm-1"); got != nil {
		t.Fatalf("after the clear: %+v", got)
	}
	h.p.Rebind("vm-1", []Grant{acmeGrant()})
	h.p.Unregister("vm-1")
	if got := h.p.currentGrant("vm-1"); got != nil {
		t.Fatalf("an unregistered VM's grant: %+v", got)
	}
}

// A credential with Methods is injected only into a request whose method it names; the rest go out uncovered.
func TestInterceptHonoursCredentialMethods(t *testing.T) {
	e := newICEnv(t, icOpts{})
	c := e.cred("api", "/", authHdr("Bearer real"))
	c.Methods = []string{"GET"}
	e.pol.Set(c)
	g := e.open()
	if resp, _ := e.get(g, "/x", "Authorization: Bearer own"); resp.StatusCode != 200 || e.up.last(t).Header.Get("Authorization") != "Bearer real" {
		t.Fatalf("GET: %d %q", resp.StatusCode, e.up.last(t).Header.Get("Authorization"))
	}
	g.raw(e.reqLine("DELETE", "/x", "Authorization: Bearer own"))
	if resp, _ := g.readResp(); resp.StatusCode != 200 || e.up.last(t).Header.Get("Authorization") != "Bearer own" {
		t.Fatalf("DELETE: %d %q", resp.StatusCode, e.up.last(t).Header.Get("Authorization"))
	}
}
