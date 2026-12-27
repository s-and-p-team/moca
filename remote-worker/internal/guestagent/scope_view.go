package guestagent

import (
	"path"
	"sort"
	"strings"
)

// The view of a scoped command (aiac-intent #249). The scope names three kinds of workspace paths, as globs
// relative to the workspace root:
//   - hide: absent from the command's view;
//   - read: readable, and a write to them fails (EROFS);
//   - write: writable, and the change reaches the workspace.
//
// Everything else is readable, and a write to it succeeds in the command's view and is discarded when the
// command ends. scope_view_linux.go builds the view from mounts in the command's own mount namespace: an
// overlay over the workspace with a throwaway upper layer, whiteouts for the hidden paths, and bind mounts of
// the real workspace for the read-only and writable ones. Nothing of the mechanism is in the view.
//
// A scope with only hide (#248's shape) means "everything but the hidden paths is writable": its write is `**`.

// viewEntry is one workspace path: Rel relative to the root (slash-separated), and whether it is a folder.
type viewEntry struct {
	Rel string
	Dir bool
}

// viewPlan is how a view is built from the workspace's entries: which paths become whiteouts (hidden), which
// are bound read-write from the real workspace, and which read-only. A folder is bound whole when the pattern
// covers it and everything in it, and nothing in it is hidden or needs another kind; otherwise its entries are
// planned one by one. "." is the workspace root itself.
type viewPlan struct {
	Whiteouts []string
	Write     []string
	Read      []string
}

// probeSegment stands for "any entry in this folder" when checking that a pattern covers a folder whole.
const probeSegment = "\x00any"

// planView plans the view of entries (every path in the workspace, any order) for the scope.
func planView(entries []viewEntry, hide, read, write []string) viewPlan {
	if len(read) == 0 && len(write) == 0 {
		write = []string{"**"}
	}
	// The patterns are split once, each path once, and each answer kept (aiac-intent #276): a plan asks about
	// every entry several times (hidden? an exception? writable? read-only?), and splitting the pattern and the
	// path again for each question made the plan the costliest step on a large workspace. The rules are
	// scopeMatch's.
	segsOf := map[string][]string{}
	splitRel := func(rel string) []string {
		if v, ok := segsOf[rel]; ok {
			return v
		}
		v := strings.Split(rel, "/")
		segsOf[rel] = v
		return v
	}
	matcher := func(patterns []string) func(string) bool {
		var compiled [][]string
		for _, p := range patterns {
			if p != "" {
				compiled = append(compiled, strings.Split(strings.Trim(p, "/"), "/"))
			}
		}
		memo := map[string]bool{}
		return func(rel string) bool {
			if v, ok := memo[rel]; ok {
				return v
			}
			v := false
			segs := splitRel(rel)
			for _, c := range compiled {
				if matchSegments(c, segs) {
					v = true
					break
				}
			}
			memo[rel] = v
			return v
		}
	}
	byParent := map[string][]viewEntry{}
	for _, e := range entries {
		byParent[parentOf(e.Rel)] = append(byParent[parentOf(e.Rel)], e)
	}
	for _, kids := range byParent {
		sort.Slice(kids, func(i, j int) bool { return kids[i].Rel < kids[j].Rel })
	}
	exceptions := readExceptions(read, write)
	isHidden, isException, isWritable, isRead := matcher(hide), matcher(exceptions), matcher(write), matcher(read)
	// belowMemo reports whether matches holds for any entry under dir, at any depth. Each folder's answer is
	// worked out once and kept (aiac-intent #276): plan asks it of every folder on its way down, and without the
	// memo each question walked the folder's whole subtree again, so the plan grew faster than the workspace.
	belowMemo := func(matches func(string) bool) func(string) bool {
		memo := map[string]bool{}
		var below func(dir string) bool
		below = func(dir string) bool {
			if v, ok := memo[dir]; ok {
				return v
			}
			v := false
			for _, k := range byParent[dir] {
				if matches(k.Rel) || (k.Dir && below(k.Rel)) {
					v = true
					break
				}
			}
			memo[dir] = v
			return v
		}
		return below
	}
	hiddenUnder := belowMemo(isHidden)
	writableUnder := belowMemo(isWritable)
	var p viewPlan
	// protect binds read-only, on top of a folder bound whole read-write, each entry under dir that an exception
	// covers: buildView mounts the read-only binds after the read-write ones, so the nested bind wins.
	var protect func(dir string)
	protect = func(dir string) {
		for _, k := range byParent[dir] {
			switch {
			case isHidden(k.Rel):
				// Never reached: a folder with a hidden path below is not bound whole.
			case k.Dir && covers(exceptions, k.Rel):
				p.Read = append(p.Read, k.Rel)
			case !k.Dir && isException(k.Rel):
				p.Read = append(p.Read, k.Rel)
			case k.Dir:
				protect(k.Rel)
			}
		}
	}
	var plan func(e viewEntry)
	plan = func(e viewEntry) {
		if e.Rel != "." && isHidden(e.Rel) {
			p.Whiteouts = append(p.Whiteouts, e.Rel)
			return
		}
		if !e.Dir {
			switch {
			case isException(e.Rel):
				p.Read = append(p.Read, e.Rel)
			case isWritable(e.Rel):
				p.Write = append(p.Write, e.Rel)
			case isRead(e.Rel):
				p.Read = append(p.Read, e.Rel)
			}
			return
		}
		hiddenBelow := hiddenUnder(e.Rel)
		if !hiddenBelow && covers(exceptions, e.Rel) {
			p.Read = append(p.Read, e.Rel)
			return
		}
		if !hiddenBelow && covers(write, e.Rel) {
			p.Write = append(p.Write, e.Rel)
			protect(e.Rel)
			return
		}
		writableBelow := writableUnder(e.Rel)
		if !hiddenBelow && !writableBelow && covers(read, e.Rel) {
			p.Read = append(p.Read, e.Rel)
			return
		}
		for _, k := range byParent[e.Rel] {
			plan(k)
		}
	}
	plan(viewEntry{Rel: ".", Dir: true})
	return p
}

// readExceptions are the read patterns that name a path inside a writable pattern (aiac-intent, the writable .git
// scope): `.git/hooks/**` and `.git/config` with `.git/**` writable. Inside the writable folder they stay
// read-only, so a command that may change the repository's data cannot plant a hook or change its config. A read
// pattern with no literal folder (`**`, `**/*.md`) is no exception: it is the task's read grant, and a write grant
// beats it, as before.
func readExceptions(read, write []string) []string {
	var out []string
	for _, r := range read {
		lit := literalPrefix(r)
		if lit == "" {
			continue
		}
		for _, w := range write {
			if w != "" && w != r && scopeMatch(w, lit) {
				out = append(out, r)
				break
			}
		}
	}
	return out
}

// literalPrefix is the segments of pattern before its first segment with a wildcard, slash-joined.
func literalPrefix(pattern string) string {
	var lit []string
	for _, seg := range strings.Split(strings.Trim(pattern, "/"), "/") {
		if strings.ContainsAny(seg, "*?[") {
			break
		}
		lit = append(lit, seg)
	}
	return strings.Join(lit, "/")
}

// parentOf is the folder of rel, "." for an entry at the root.
func parentOf(rel string) string {
	if d := path.Dir(rel); d != "" {
		return d
	}
	return "."
}

// anyMatch reports whether any pattern matches rel (scopeMatch).
func anyMatch(patterns []string, rel string) bool {
	for _, p := range patterns {
		if p != "" && scopeMatch(p, rel) {
			return true
		}
	}
	return false
}

// covers reports whether a pattern matches the folder dir and anything in it, so the folder can be bound whole
// (`notes/**` covers notes; `notes/*.md` does not).
func covers(patterns []string, dir string) bool {
	probe := probeSegment
	if dir != "." {
		probe = dir + "/" + probeSegment
	}
	for _, p := range patterns {
		if p == "" {
			continue
		}
		self := dir == "." || scopeMatch(p, dir)
		if self && coversAnything(p, probe) {
			return true
		}
	}
	return false
}

// coversAnything is scopeMatch for a probe path, whose last segment stands for any name: only a `**` (or a
// `*` that the probe reaches) can match it, never a literal segment.
func coversAnything(pattern, probe string) bool {
	pat := strings.Split(strings.Trim(pattern, "/"), "/")
	segs := strings.Split(probe, "/")
	return matchProbe(pat, segs)
}

func matchProbe(pat, segs []string) bool {
	for len(pat) > 0 {
		if pat[0] == "**" {
			rest := pat[1:]
			for i := 0; i <= len(segs); i++ {
				if matchProbe(rest, segs[i:]) {
					return true
				}
			}
			return false
		}
		if len(segs) == 0 {
			return false
		}
		if segs[0] == probeSegment {
			if pat[0] != "*" {
				return false
			}
		} else if ok, err := path.Match(pat[0], segs[0]); err != nil || !ok {
			return false
		}
		pat, segs = pat[1:], segs[1:]
	}
	return len(segs) == 0
}
