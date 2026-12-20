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
	byParent := map[string][]viewEntry{}
	for _, e := range entries {
		byParent[parentOf(e.Rel)] = append(byParent[parentOf(e.Rel)], e)
	}
	for _, kids := range byParent {
		sort.Slice(kids, func(i, j int) bool { return kids[i].Rel < kids[j].Rel })
	}
	var below func(dir string, f func(viewEntry) bool) bool
	// below reports whether f holds for any entry under dir, at any depth.
	below = func(dir string, f func(viewEntry) bool) bool {
		for _, k := range byParent[dir] {
			if f(k) || (k.Dir && below(k.Rel, f)) {
				return true
			}
		}
		return false
	}
	var p viewPlan
	var plan func(e viewEntry)
	plan = func(e viewEntry) {
		if e.Rel != "." && anyMatch(hide, e.Rel) {
			p.Whiteouts = append(p.Whiteouts, e.Rel)
			return
		}
		if !e.Dir {
			switch {
			case anyMatch(write, e.Rel):
				p.Write = append(p.Write, e.Rel)
			case anyMatch(read, e.Rel):
				p.Read = append(p.Read, e.Rel)
			}
			return
		}
		hiddenBelow := below(e.Rel, func(k viewEntry) bool { return anyMatch(hide, k.Rel) })
		if !hiddenBelow && covers(write, e.Rel) {
			p.Write = append(p.Write, e.Rel)
			return
		}
		writableBelow := below(e.Rel, func(k viewEntry) bool { return anyMatch(write, k.Rel) })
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
