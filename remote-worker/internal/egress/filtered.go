package egress

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
)

// DefaultFilteredRoot is the host store's root when SH_FILTERED_ROOT is unset.
const DefaultFilteredRoot = "/srv/filtered"

// FilteredCredentials is the `filtered` credential policy (MOCA_EGRESS_CREDENTIALS=filtered,
// aiac-intent #281). It answers from the host's store of what the policy filter took out of a run's
// workspace (contract C3: <root>/<workspace_key>/manifest.json and files/<relpath>), and only for
// what the caller's VM's current grant lends (contract C4):
//
//   - a credential is returned only when the grant names it for the host looked up, and the
//     manifest lists it for that same host[:port];
//   - its PathPrefix is the grant's path prefix and its Methods the grant's methods, so the
//     interceptor injects it into a matching request only;
//   - its header is the manifest's (header and scheme), with the value read from the `KEY=` line of
//     files/<file>, a file the manifest lists as brokered. A blocked file is never read.
//
// Nothing is cached. The grant is read from the proxy on every Lookup, and the store is read again
// for every Lookup that a grant covers, so a Rebind that clears the grant, or a store removed with
// its workspace, ends injection at the next request. Lookup is called once per CONNECT and once per
// intercepted request, and a covered one reads two small files: cheap beside the TLS it rides on.
//
// With no grant, or none for the host, Lookup returns nothing without touching the store: the
// request goes out with the stand-in the guest holds. So that it can (the guest trusts only the
// interception CA), Brokered tells the proxy to intercept every host:port the run's manifest lists
// for a brokered credential, granted or not; the interceptor then forwards an uncovered request
// as the guest sent it, verifying the upstream with the configured roots.
type FilteredCredentials struct {
	root string

	mu      sync.Mutex
	current func(vmID string) []Grant // set by NewProxy (bindGrants); nil: no grant anywhere
}

// NewFilteredCredentials returns the policy for the store at root.
func NewFilteredCredentials(root string) (*FilteredCredentials, error) {
	if root == "" || !filepath.IsAbs(root) {
		return nil, fmt.Errorf("the filtered store's root must be an absolute path, not %q", root)
	}
	return &FilteredCredentials{root: filepath.Clean(root)}, nil
}

// Root is the store's root, for the boot log.
func (f *FilteredCredentials) Root() string { return f.root }

func (f *FilteredCredentials) bindGrants(current func(vmID string) []Grant) {
	f.mu.Lock()
	f.current = current
	f.mu.Unlock()
}

func (f *FilteredCredentials) grantOf(vmID string) []Grant {
	f.mu.Lock()
	cur := f.current
	f.mu.Unlock()
	if cur == nil {
		return nil
	}
	return cur(vmID)
}

// filteredManifest is C3's manifest.json.
type filteredManifest struct {
	Files []struct {
		Path    string `json:"path"`
		Outcome string `json:"outcome"`
		Kind    string `json:"kind"`
	} `json:"files"`
	Credentials map[string]struct {
		File   string `json:"file"`
		Key    string `json:"key"`
		Host   string `json:"host"`
		Header string `json:"header"`
		Scheme string `json:"scheme"`
	} `json:"credentials"`
}

// errFilteredStore is what a Lookup returns when a grant covers the host but the store cannot
// answer: the caller refuses with 503 credential_unavailable. It names no path or value.
var errFilteredStore = errors.New("egress: the filtered store cannot answer for this grant")

// Lookup implements CredentialPolicy.
func (f *FilteredCredentials) Lookup(_ context.Context, c Caller, host string) ([]Credential, error) {
	type lent struct {
		g    Grant
		port int
	}
	var covered []lent
	for _, g := range f.grantOf(c.VMID) {
		h, port, ok := grantHostPort(g.Host)
		if !ok || h != host || g.Credential == "" || len(g.Methods) == 0 || !strings.HasPrefix(g.PathPrefix, "/") {
			continue
		}
		covered = append(covered, lent{g, port})
	}
	if len(covered) == 0 {
		return nil, nil
	}
	m, dir, err := f.manifest(c.SessionID)
	if err != nil {
		return nil, err
	}
	var out []Credential
	for _, l := range covered {
		mc, ok := m.Credentials[l.g.Credential]
		if !ok {
			continue // the grant names a credential this run's filter did not take out
		}
		if mh, mport, ok := grantHostPort(mc.Host); !ok || mh != host || mport != l.port {
			continue // the owner's setting lends it to another host
		}
		if !brokeredFile(m, mc.File) || mc.Key == "" {
			continue // a blocked file, or one the manifest does not list, is never credentialed
		}
		val, err := envValue(filepath.Join(dir, "files", filepath.FromSlash(mc.File)), mc.Key)
		if err != nil {
			return nil, errFilteredStore
		}
		if val == "" {
			continue
		}
		name := mc.Header
		if name == "" {
			name = "Authorization"
		}
		v := val
		if mc.Scheme != "" {
			v = mc.Scheme + " " + val
		}
		// The control plane's header grammar (cpcreds.go): no Host, Cookie, Proxy-* or X-Moca-*.
		if !validHeaderName(name) || strings.ContainsAny(v, "\r\n\x00") {
			return nil, errFilteredStore
		}
		out = append(out, Credential{
			Name: l.g.Credential, PathPrefix: l.g.PathPrefix, Subject: c.Subject, Port: l.port,
			Headers: []Header{{Name: name, Value: v}},
			Methods: append([]string(nil), l.g.Methods...),
		})
	}
	return out, nil
}

// Brokered implements brokeredHosts: whether the run's manifest lists a credential of a brokered
// file (the same test Lookup applies) for host:port, whatever the caller's grant. A run with no
// store, or a session id that cannot name one, brokers nothing; a store that exists but cannot be
// read is an error. The credential's value is not read.
func (f *FilteredCredentials) Brokered(c Caller, host string, port int) (bool, error) {
	if !validStoreID(c.SessionID) {
		return false, nil
	}
	m, _, err := f.manifest(c.SessionID)
	if err != nil {
		if _, serr := os.Stat(filepath.Join(f.root, c.SessionID, "manifest.json")); errors.Is(serr, os.ErrNotExist) {
			return false, nil
		}
		return false, err
	}
	for _, mc := range m.Credentials {
		mh, mport, ok := grantHostPort(mc.Host)
		if !ok || mh != host || mport != port {
			continue
		}
		if brokeredFile(m, mc.File) && mc.Key != "" {
			return true, nil
		}
	}
	return false, nil
}

func validStoreID(sessionID string) bool {
	return sessionID != "" && sessionID != "." && sessionID != ".." && !strings.ContainsAny(sessionID, `/\`)
}

// manifest reads the session's manifest. A session id that is not one path element is refused, so
// a caller can never name a store outside root.
func (f *FilteredCredentials) manifest(sessionID string) (*filteredManifest, string, error) {
	if !validStoreID(sessionID) {
		return nil, "", errFilteredStore
	}
	dir := filepath.Join(f.root, sessionID)
	b, err := os.ReadFile(filepath.Join(dir, "manifest.json"))
	if err != nil {
		return nil, "", errFilteredStore
	}
	var m filteredManifest
	if err := json.Unmarshal(b, &m); err != nil {
		return nil, "", errFilteredStore
	}
	return &m, dir, nil
}

// brokeredFile reports whether the manifest lists path as a brokered file, and path is a local
// relative path (no "..", not absolute).
func brokeredFile(m *filteredManifest, path string) bool {
	if path == "" || !filepath.IsLocal(filepath.FromSlash(path)) {
		return false
	}
	found := false
	for _, e := range m.Files {
		if e.Path != path {
			continue
		}
		if e.Outcome != "brokered" {
			return false // blocked (or anything else) wins over a brokered entry of the same path
		}
		found = true
	}
	return found
}

// envValue is the value of key's `KEY=value` line in the env file at path; "" when absent. An
// `export ` prefix and one pair of matching quotes around the value are taken off.
func envValue(path, key string) (string, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	sc := bufio.NewScanner(bytes.NewReader(b))
	sc.Buffer(make([]byte, 0, 64<<10), 1<<20)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		line = strings.TrimPrefix(line, "export ")
		k, v, ok := strings.Cut(line, "=")
		if !ok || strings.TrimSpace(k) != key {
			continue
		}
		v = strings.TrimSpace(v)
		if len(v) >= 2 && (v[0] == '"' || v[0] == '\'') && v[len(v)-1] == v[0] {
			v = v[1 : len(v)-1]
		}
		return v, nil
	}
	return "", sc.Err()
}

// grantHostPort splits a grant's host[:port] into the normalised host and the port (443 when
// absent).
func grantHostPort(hp string) (string, int, bool) {
	h, port := hp, 443
	if sh, sp, err := net.SplitHostPort(hp); err == nil {
		n, err := strconv.Atoi(sp)
		if err != nil || n <= 0 || n > 65535 {
			return "", 0, false
		}
		h, port = sh, n
	}
	nh, err := NormalizeHost(h)
	if err != nil {
		return "", 0, false
	}
	return nh, port, true
}
