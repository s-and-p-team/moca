package guestagent

import (
	"fmt"
	"path"
	"strings"
)

// A call's drop (Request.Drop, aiac-intent #283). When the session's task changes, the authority that decides its
// calls (Sentry, through the harness and the relay) names the workspace paths the new task may not have: the
// folders of customers the task is not about, as globs relative to the workspace root (`customers/acme/**`). The
// first Exec of the new task carries them, and its guest removes every matching path, as root, before anything
// else in the Exec (drop_linux.go): before the store a dead VM left comes back, and before a scoped command's view
// is built. A matched folder goes with everything in it; a symlink is removed itself, never followed; the #248
// store and the workspace root are never matched (scopeHides). The data comes back only the way it came, from the
// host (the company API), for a later task that may have it.

// checkDrop refuses a drop that is not a list of workspace-relative globs: an empty pattern, an absolute one, one
// with a `.` or `..` segment (it could only ever name something outside the workspace, or the workspace itself),
// or one whose segment is not a glob. A refused drop fails the request before anything is removed.
func checkDrop(patterns []string) error {
	for _, p := range patterns {
		if p == "" {
			return fmt.Errorf("an empty pattern")
		}
		if strings.HasPrefix(p, "/") {
			return fmt.Errorf("%q is not relative to the workspace", p)
		}
		for _, seg := range strings.Split(strings.TrimSuffix(p, "/"), "/") {
			if seg == "" || seg == "." || seg == ".." {
				return fmt.Errorf("%q is not a path under the workspace", p)
			}
			if _, err := path.Match(seg, ""); err != nil {
				return fmt.Errorf("%q: %w", p, err)
			}
		}
	}
	return nil
}

// dropMayMatchBelow reports whether any pattern can match a path under the folder rel, so the drop's walk goes
// into it only then: `customers/acme/**` walks customers and nothing else.
func dropMayMatchBelow(patterns []string, rel string) bool {
	segs := strings.Split(rel, "/")
	for _, p := range patterns {
		if p != "" && prefixMatch(strings.Split(strings.Trim(p, "/"), "/"), segs) {
			return true
		}
	}
	return false
}

// prefixMatch reports whether pat can match a path that has segs as a strict prefix: segs is matched segment by
// segment, and a `**` can match anything below.
func prefixMatch(pat, segs []string) bool {
	for len(segs) > 0 {
		if len(pat) == 0 {
			return false
		}
		if pat[0] == "**" {
			return true
		}
		if ok, err := path.Match(pat[0], segs[0]); err != nil || !ok {
			return false
		}
		pat, segs = pat[1:], segs[1:]
	}
	return len(pat) > 0
}
