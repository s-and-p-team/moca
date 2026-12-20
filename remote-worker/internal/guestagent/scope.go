package guestagent

import (
	"path"
	"strings"
)

// A scoped command (Request.Hide, aiac-intent #248). The authority that allowed the call (Sentry's policy
// service, through the harness and the relay) names workspace paths the command must not see: what the session
// may never read. A per-exec VM serves one command, so the guest can shape the workspace for that one command:
// scope_linux.go moves each hidden path into a root-only store on the workspace's own filesystem (a rename, so
// nothing is copied and nothing is lost), runs the command as the unprivileged exec identity through the lease
// shim (no root, no capabilities, no_new_privs, seccomp), and moves the paths back after it. The paths are
// absent for the command (ENOENT), and the rest of the workspace persists as before.

// scopeStore is the store's name at the workspace root: root-owned, mode 0700, present only while a scoped
// command runs (or after a VM died in one, until the next request restores it).
const scopeStore = ".moca-scope"

// scopeManifest is the store's record of what it holds: each entry's name in the store and its workspace path.
const scopeManifest = "manifest.json"

// scopeEntry is one hidden path: Name in the store, Rel its path relative to the workspace root.
type scopeEntry struct {
	Name string `json:"name"`
	Rel  string `json:"rel"`
}

// scopeMatch reports whether the workspace-relative path rel (slash-separated, no leading slash) matches the glob
// pattern: `**` matches zero or more whole segments, and each other segment is a path.Match pattern. A
// malformed segment matches nothing.
func scopeMatch(pattern, rel string) bool {
	return matchSegments(strings.Split(strings.Trim(pattern, "/"), "/"), strings.Split(rel, "/"))
}

func matchSegments(pat, segs []string) bool {
	for len(pat) > 0 {
		if pat[0] == "**" {
			rest := pat[1:]
			for i := 0; i <= len(segs); i++ {
				if matchSegments(rest, segs[i:]) {
					return true
				}
			}
			return false
		}
		if len(segs) == 0 {
			return false
		}
		ok, err := path.Match(pat[0], segs[0])
		if err != nil || !ok {
			return false
		}
		pat, segs = pat[1:], segs[1:]
	}
	return len(segs) == 0
}

// scopeHides reports whether any of patterns matches rel. The store itself is never hidden or matched.
func scopeHides(patterns []string, rel string) bool {
	if rel == "" || rel == "." || rel == scopeStore || strings.HasPrefix(rel, scopeStore+"/") {
		return false
	}
	for _, p := range patterns {
		if p != "" && scopeMatch(p, rel) {
			return true
		}
	}
	return false
}
