package guestagent

import (
	"bytes"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
)

// The workspace's policy filter (Sentry on Moca, aiac-intent #280). Before a session's first tool call, the harness
// sends one filter request with Sentry's filter spec (FilterSpec) as stdin. As root, the agent puts each file the
// spec names in the workspace by its stand-in, keeping its owner and mode, and answers the originals (FilterResult)
// in KindResult frames, never on stdout. The host keeps them in a root-only store outside the guest, so no later
// command's VM can read them (vmpool, filtered.go).

// The stand-in value a filtered file holds in place of each secret.
const StandIn = "stand-in"

// A filter rule's outcome: brokered (the policy lets the agent use the credential but not see it) or blocked (no
// task may use it).
const (
	FilterBrokered = "brokered"
	FilterBlocked  = "blocked"
)

// A filter rule's kind: env (each NAME= line kept, its value replaced by StandIn) or file (the whole file replaced
// by a dummy of the same kind).
const (
	FilterKindEnv  = "env"
	FilterKindFile = "file"
)

// Bounds on what one filter reads, so a workspace cannot make the guest (or the host, which holds the whole result
// in memory) buffer without bound. A file past maxFilterFileBytes fails the filter rather than being left in place.
const (
	maxFilterFileBytes  = 1 << 20
	maxFilterTotalBytes = 4 << 20
)

// FilterSpec is Sentry's filter for a session (contract C1): the files to take out, in order (a path matched by
// several rules takes the first), and each brokered credential's use.
type FilterSpec struct {
	Files       []FilterRule             `json:"files"`
	Credentials map[string]CredentialUse `json:"credentials,omitempty"`
}

// FilterRule is one entry of FilterSpec.Files: a glob relative to the workspace root (the scope's syntax:
// scopeMatch), its outcome and kind, and for an env file which NAME holds which credential.
type FilterRule struct {
	Pattern     string            `json:"pattern"`
	Outcome     string            `json:"outcome"`
	Kind        string            `json:"kind"`
	Credentials map[string]string `json:"credentials,omitempty"`
}

// CredentialUse is how a brokered credential is used: the host (host:port) it is for, and the header and scheme
// it goes in.
type CredentialUse struct {
	Host   string `json:"host"`
	Header string `json:"header"`
	Scheme string `json:"scheme"`
}

// FilterResult is a filter request's answer: every file it took out.
type FilterResult struct {
	Files []FilteredFile `json:"files"`
}

// FilteredFile is one file the filter took out: its path relative to the workspace root, the outcome and kind of
// the rule that took it, its bytes as the filter found them, and for a brokered env file, which of the rule's
// NAMEs it holds and the credential each names. StandIn says the file already held exactly its stand-in (an earlier
// filter took it out): its bytes are then no original, and the host keeps the original it stored before
// (aiac-intent #280, a re-filter after a workspace reset or a late seed).
type FilteredFile struct {
	Path        string            `json:"path"`
	Outcome     string            `json:"outcome"`
	Kind        string            `json:"kind"`
	Bytes       []byte            `json:"bytes"`
	Credentials map[string]string `json:"credentials,omitempty"`
	StandIn     bool              `json:"stand_in,omitempty"`
}

// envNameRE is the NAME of an env line, as dotenv files and shells write it.
var envNameRE = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_.]*$`)

// ParseFilterSpec decodes and checks a filter spec: every rule has a pattern, a known outcome and a known kind,
// and only an env rule names credentials. Unknown fields are refused, so a spec this agent half understands is
// never applied.
func ParseFilterSpec(b []byte) (FilterSpec, error) {
	var s FilterSpec
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&s); err != nil {
		return FilterSpec{}, fmt.Errorf("filter spec: %w", err)
	}
	if dec.More() {
		return FilterSpec{}, fmt.Errorf("filter spec: trailing data after the spec")
	}
	for i, r := range s.Files {
		switch {
		case strings.TrimSpace(r.Pattern) == "":
			return FilterSpec{}, fmt.Errorf("filter spec: files[%d]: empty pattern", i)
		case r.Outcome != FilterBrokered && r.Outcome != FilterBlocked:
			return FilterSpec{}, fmt.Errorf("filter spec: files[%d]: outcome %q is not %q or %q", i, clip(r.Outcome), FilterBrokered, FilterBlocked)
		case r.Kind != FilterKindEnv && r.Kind != FilterKindFile:
			return FilterSpec{}, fmt.Errorf("filter spec: files[%d]: kind %q is not %q or %q", i, clip(r.Kind), FilterKindEnv, FilterKindFile)
		case len(r.Credentials) > 0 && r.Kind != FilterKindEnv:
			return FilterSpec{}, fmt.Errorf("filter spec: files[%d]: only an env rule names credentials", i)
		}
		for name, cred := range r.Credentials {
			if !envNameRE.MatchString(name) || cred == "" {
				return FilterSpec{}, fmt.Errorf("filter spec: files[%d]: credential %q -> %q is not a NAME and a credential", i, clip(name), clip(cred))
			}
		}
	}
	return s, nil
}

// Rule is the first rule whose pattern matches rel (workspace-relative, slash-separated), or false for none. The
// scope's store (.moca-scope) is never matched.
func (s FilterSpec) Rule(rel string) (FilterRule, bool) {
	for _, r := range s.Files {
		if scopeHides([]string{r.Pattern}, rel) {
			return r, true
		}
	}
	return FilterRule{}, false
}

// StandInFor is a file's stand-in for its rule's kind, and for an env file the NAMEs it holds that the rule maps
// to a credential. The host uses it too, to check a result's StandIn flags.
func StandInFor(r FilterRule, orig []byte) ([]byte, map[string]string) {
	if r.Kind == FilterKindEnv {
		return envStandIn(orig, r.Credentials)
	}
	return fileStandIn(orig), nil
}

// HoldsStandIn reports whether b is exactly its own stand-in under r: a file an earlier filter took out, whose
// bytes are no original.
func HoldsStandIn(r FilterRule, b []byte) bool {
	s, _ := StandInFor(r, b)
	return bytes.Equal(s, b)
}

// envStandIn keeps each NAME= line (an `export ` prefix included), each comment and each blank line, and replaces
// every value by StandIn. A quoted value that runs over several lines is replaced whole, and any other line (one
// that is neither a comment nor NAME=) is dropped: what the filter cannot read as a name is never kept. creds is
// the rule's NAME -> credential map; found is the part of it whose NAME the file holds.
func envStandIn(orig []byte, creds map[string]string) (out []byte, found map[string]string) {
	var b bytes.Buffer
	lines := strings.Split(string(orig), "\n")
	// A final newline splits into a last empty element: it is the newline, not a line.
	trailing := len(lines) > 0 && lines[len(lines)-1] == ""
	if trailing {
		lines = lines[:len(lines)-1]
	}
	var open byte // the quote of a value still open from an earlier line, or 0
	for _, raw := range lines {
		line, cr := strings.CutSuffix(raw, "\r")
		if open != 0 {
			if closesQuote(line, open) {
				open = 0
			}
			continue // the rest of a multi-line value
		}
		trim := strings.TrimSpace(line)
		if trim == "" || strings.HasPrefix(trim, "#") {
			b.WriteString(line)
		} else {
			name, value, ok := strings.Cut(trim, "=")
			prefix := ""
			if n, isExport := strings.CutPrefix(name, "export "); isExport {
				prefix, name = "export ", strings.TrimSpace(n)
			}
			name = strings.TrimSpace(name)
			if !ok || !envNameRE.MatchString(name) {
				continue // not a NAME= line: dropped
			}
			value = strings.TrimSpace(value)
			if len(value) > 0 && (value[0] == '"' || value[0] == '\'') && !closesQuote(value[1:], value[0]) {
				open = value[0]
			}
			b.WriteString(prefix + name + "=" + StandIn)
			if cred, ok := creds[name]; ok {
				if found == nil {
					found = map[string]string{}
				}
				found[name] = cred
			}
		}
		if cr {
			b.WriteByte('\r')
		}
		b.WriteByte('\n')
	}
	out = b.Bytes()
	if !trailing && len(out) > 0 {
		out = out[:len(out)-1]
		if bytes.HasSuffix(out, []byte("\r")) {
			out = out[:len(out)-1]
		}
	}
	return out, found
}

// closesQuote reports whether s holds the closing quote q of a value (a double quote escaped by a backslash does
// not close it; a single-quoted value has no escapes).
func closesQuote(s string, q byte) bool {
	for i := 0; i < len(s); i++ {
		switch {
		case q == '"' && s[i] == '\\':
			i++
		case s[i] == q:
			return true
		}
	}
	return false
}

// pemBeginRE and pemEndRE are a PEM block's boundary lines.
var (
	pemBeginRE = regexp.MustCompile(`^-----BEGIN ([A-Z0-9 ]+)-----$`)
	pemEndRE   = regexp.MustCompile(`^-----END ([A-Z0-9 ]+)-----$`)
)

// fileStandIn is a file kind's dummy: for a PEM file, each block's BEGIN and END lines around a single StandIn
// line (a key stays a key of the same type to whatever reads it); for anything else, StandIn. Nothing else of the
// original is kept.
func fileStandIn(orig []byte) []byte {
	var b bytes.Buffer
	label := ""
	for _, raw := range strings.Split(string(orig), "\n") {
		line := strings.TrimSpace(raw)
		if label == "" {
			if m := pemBeginRE.FindStringSubmatch(line); m != nil {
				label = m[1]
				b.WriteString("-----BEGIN " + label + "-----\n" + StandIn + "\n")
			}
			continue
		}
		if m := pemEndRE.FindStringSubmatch(line); m != nil && m[1] == label {
			b.WriteString("-----END " + label + "-----\n")
			label = ""
		}
	}
	if label != "" {
		// A block with no END: closed as it opened, so the dummy is still a well-formed block.
		b.WriteString("-----END " + label + "-----\n")
	}
	if b.Len() == 0 {
		return []byte(StandIn + "\n")
	}
	return b.Bytes()
}
