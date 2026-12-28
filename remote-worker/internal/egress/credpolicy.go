package egress

import (
	"bufio"
	"context"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/rossoctl/moca/remote-worker/internal/egress/control"
)

// Header is one header injected into an intercepted request.
type Header struct{ Name, Value string }

// Credential is one element of an owner's credential set for a host.
type Credential struct {
	Name, PathPrefix, Subject string
	Port                      int
	Headers                   []Header
	ExpiresAt                 time.Time // zero: the static resolver
	// Methods, when non-empty, are the only request methods the element is injected into
	// (the filtered policy's grant, aiac-intent #281); a request with another method is
	// forwarded as uncovered. Empty: every method, as for the control plane's credentials.
	Methods []string
}

// Grant is one brokered credential lent to a VM's current call (aiac-intent #281).
type Grant = control.Grant

// grantBound is a CredentialPolicy that answers from the caller's current grant. NewProxy hands
// it the proxy's view of each VM's grant, so every Lookup reads the grant as it is now.
type grantBound interface {
	bindGrants(current func(vmID string) []Grant)
}

// brokeredHosts is a CredentialPolicy that names, beyond what Lookup lends, the destinations it
// brokers for a run whether or not this caller holds a grant now (aiac-intent #281, the filtered
// policy). The proxy intercepts such a destination for every caller of the run, so an ungranted
// HTTPS request reaches the upstream through the interceptor (with the guest's own stand-in
// Authorization), not through a blind tunnel the guest's trust store could not verify: the guest
// trusts only the interception CA.
type brokeredHosts interface {
	// Brokered reports whether host:port is a brokered credential's destination for c's run.
	// A non-nil error means "unknown": the caller refuses with 503 credential_unavailable.
	Brokered(c Caller, host string, port int) (bool, error)
}

// CredentialPolicy looks up the credentials an owner holds for a host. A host
// with any credential on the requested port is never tunnelled or forwarded
// blind (I5): it is intercepted, or refused.
type CredentialPolicy interface {
	// Lookup is called after the allowlist and address checks, once per
	// CONNECT or plain-HTTP request, and again per request inside an
	// intercepted connection. host is normalised (lower case, no trailing
	// dot). The result is the owner's whole set for host, every port and
	// prefix; empty means none. A non-nil error means "unknown": the caller
	// refuses with 503 credential_unavailable and never tunnels.
	Lookup(ctx context.Context, c Caller, host string) ([]Credential, error)
}

// NoCredentials is the policy under which no host has a credential.
type NoCredentials struct{}

// Lookup always returns an empty set.
func (NoCredentials) Lookup(context.Context, Caller, string) ([]Credential, error) {
	return nil, nil
}

// interceptor terminates TLS for a destination that has credentials and
// serves the connection to its end (Task 9). When serve returns, the conn is
// finished.
type interceptor interface {
	serve(pc *proxyConn, t target, addrs []netip.Addr, br *bufio.Reader, ev Event)
}

// forPort keeps the elements whose Port == port.
func forPort(set []Credential, port int) []Credential {
	var out []Credential
	for _, c := range set {
		if c.Port == port {
			out = append(out, c)
		}
	}
	return out
}

// selectFor picks the element with the longest PathPrefix matching path on a
// '/' boundary, or ok=false. set is already forPort-filtered.
func selectFor(set []Credential, path string) (c Credential, ok bool) {
	for _, e := range set {
		if !prefixMatches(e.PathPrefix, path) {
			continue
		}
		if !ok || len(e.PathPrefix) > len(c.PathPrefix) {
			c, ok = e, true
		}
	}
	return c, ok
}

func prefixMatches(prefix, path string) bool {
	if prefix == "/" {
		return strings.HasPrefix(path, "/")
	}
	prefix = strings.TrimSuffix(prefix, "/")
	if path == prefix || strings.HasPrefix(path, prefix+"/") {
		return true
	}
	// A repository prefix also covers git's smart-HTTP clone form, which
	// appends ".git" to the repository name: a destination of
	// github.com/OWNER/REPO covers /OWNER/REPO.git/info/refs (#1340).
	return path == prefix+".git" || strings.HasPrefix(path, prefix+".git/")
}

// forMethod keeps the elements that may be injected into a request with method: those with no
// Methods, and those whose Methods name it.
func forMethod(set []Credential, method string) []Credential {
	var out []Credential
	for _, c := range set {
		if len(c.Methods) == 0 || slices.ContainsFunc(c.Methods, func(m string) bool { return strings.EqualFold(m, method) }) {
			out = append(out, c)
		}
	}
	return out
}

// pathScoped reports whether any element has a PathPrefix other than "/".
func pathScoped(set []Credential) bool {
	for _, c := range set {
		if c.PathPrefix != "/" {
			return true
		}
	}
	return false
}
