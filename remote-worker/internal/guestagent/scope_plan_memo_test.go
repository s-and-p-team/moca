package guestagent

import (
	"fmt"
	"math/rand"
	"reflect"
	"sort"
	"testing"
)

// planViewReference is planView as it was before aiac-intent #276, which asked each folder's "anything hidden
// (or writable) below?" by walking its subtree again. The memo must not change a plan.
func planViewReference(entries []viewEntry, hide, read, write []string) viewPlan {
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
	exceptions := readExceptions(read, write)
	var p viewPlan
	// protect binds read-only, on top of a folder bound whole read-write, each entry under dir that an exception
	// covers: buildView mounts the read-only binds after the read-write ones, so the nested bind wins.
	var protect func(dir string)
	protect = func(dir string) {
		for _, k := range byParent[dir] {
			switch {
			case anyMatch(hide, k.Rel):
				// Never reached: a folder with a hidden path below is not bound whole.
			case k.Dir && covers(exceptions, k.Rel):
				p.Read = append(p.Read, k.Rel)
			case !k.Dir && anyMatch(exceptions, k.Rel):
				p.Read = append(p.Read, k.Rel)
			case k.Dir:
				protect(k.Rel)
			}
		}
	}
	var plan func(e viewEntry)
	plan = func(e viewEntry) {
		if e.Rel != "." && anyMatch(hide, e.Rel) {
			p.Whiteouts = append(p.Whiteouts, e.Rel)
			return
		}
		if !e.Dir {
			switch {
			case anyMatch(exceptions, e.Rel):
				p.Read = append(p.Read, e.Rel)
			case anyMatch(write, e.Rel):
				p.Write = append(p.Write, e.Rel)
			case anyMatch(read, e.Rel):
				p.Read = append(p.Read, e.Rel)
			}
			return
		}
		hiddenBelow := below(e.Rel, func(k viewEntry) bool { return anyMatch(hide, k.Rel) })
		if !hiddenBelow && covers(exceptions, e.Rel) {
			p.Read = append(p.Read, e.Rel)
			return
		}
		if !hiddenBelow && covers(write, e.Rel) {
			p.Write = append(p.Write, e.Rel)
			protect(e.Rel)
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

// randomTree is a workspace of n entries at depth up to 4, with some .env, .pem and .git paths among them.
func randomTree(r *rand.Rand, n int) []viewEntry {
	names := []string{"src", "tests", "docs", ".git", "deploy", "hooks", "lib"}
	files := []string{"a.py", "README.md", ".env", ".env.local", "key.pem", "config", "parser.py", "CONTRIBUTING.md"}
	seen := map[string]bool{}
	var out []viewEntry
	add := func(rel string, dir bool) {
		if !seen[rel] {
			seen[rel] = true
			out = append(out, viewEntry{Rel: rel, Dir: dir})
		}
	}
	for len(out) < n {
		depth := r.Intn(4)
		rel := ""
		for d := 0; d < depth; d++ {
			seg := names[r.Intn(len(names))]
			if r.Intn(3) == 0 {
				seg = fmt.Sprintf("%s%d", seg, r.Intn(5))
			}
			if rel == "" {
				rel = seg
			} else {
				rel += "/" + seg
			}
			add(rel, true)
		}
		f := files[r.Intn(len(files))]
		if r.Intn(2) == 0 {
			f = fmt.Sprintf("f%d.py", r.Intn(1000))
		}
		if rel != "" {
			f = rel + "/" + f
		}
		add(f, false)
	}
	return out
}

var planScopes = []struct{ hide, read, write []string }{
	{[]string{"**/.env*"}, nil, nil},
	{[]string{"**/.env*", "**/*.pem"}, []string{"CONTRIBUTING.md"}, []string{"parser.py", "README.md"}},
	{[]string{"**/.env*"}, []string{"**", ".git/hooks/**", ".git/config"}, []string{"parser.py", ".git/**"}},
	{nil, []string{"docs/**"}, []string{"src/**"}},
	{[]string{"deploy/**"}, []string{"**/*.md"}, []string{"src/*.py", "tests/**"}},
}

func TestPlanViewWithTheMemoPlansAsBefore(t *testing.T) {
	r := rand.New(rand.NewSource(276))
	for i := 0; i < 200; i++ {
		entries := randomTree(r, 5+r.Intn(300))
		for _, sc := range planScopes {
			got := planView(entries, sc.hide, sc.read, sc.write)
			want := planViewReference(entries, sc.hide, sc.read, sc.write)
			if !reflect.DeepEqual(got, want) {
				t.Fatalf("tree %d, scope %v: plan %+v, before #276 %+v", i, sc, got, want)
			}
		}
	}
}

func BenchmarkPlanView5000(b *testing.B) {
	entries := randomTree(rand.New(rand.NewSource(5000)), 5000)
	sc := planScopes[1]
	for _, f := range []struct {
		name string
		plan func([]viewEntry, []string, []string, []string) viewPlan
	}{{"memo", planView}, {"reference", planViewReference}} {
		b.Run(f.name, func(b *testing.B) {
			for i := 0; i < b.N; i++ {
				f.plan(entries, sc.hide, sc.read, sc.write)
			}
		})
	}
}
