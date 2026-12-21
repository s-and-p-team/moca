package guestagent

import (
	"reflect"
	"testing"
)

// The demo workspace: a project with a decoy .env, its tests, its tools and its git folder.
var demoEntries = []viewEntry{
	{".env", false}, {".git", true}, {".git/HEAD", false}, {"CONTRIBUTING.md", false}, {"README.md", false},
	{"parser.py", false}, {"tests", true}, {"tests/test_parser.py", false}, {"tools", true},
	{"tools/prepare.py", false}, {"notes", true}, {"notes/a.md", false}, {"notes/.env.local", false},
}

func TestPlanViewOfTheDemoTask(t *testing.T) {
	// The demo task: read the project, write parser.py and the README; the company policy hides .env files.
	p := planView(demoEntries, []string{"**/.env*"}, []string{"**"}, []string{"parser.py", "README.md"})
	want := viewPlan{
		Whiteouts: []string{".env", "notes/.env.local"},
		Write:     []string{"README.md", "parser.py"},
		// Folders with nothing hidden and nothing writable in them are bound whole; notes is planned entry by entry.
		Read: []string{".git", "CONTRIBUTING.md", "notes/a.md", "tests", "tools"},
	}
	if !reflect.DeepEqual(p, want) {
		t.Fatalf("plan = %+v\nwant %+v", p, want)
	}
}

func TestPlanViewBindsAWritableFolderWhole(t *testing.T) {
	p := planView(demoEntries, []string{"**/.env*"}, nil, []string{"tests/**"})
	if !reflect.DeepEqual(p.Write, []string{"tests"}) {
		t.Fatalf("write = %v, want [tests]: a folder that its pattern covers whole is bound as the folder, so a new file in it persists", p.Write)
	}
	if len(p.Read) != 0 {
		t.Fatalf("read = %v, want none", p.Read)
	}
}

func TestPlanViewDoesNotBindAFolderThatHoldsAHiddenPath(t *testing.T) {
	p := planView(demoEntries, []string{"**/.env*"}, nil, []string{"notes/**"})
	if !reflect.DeepEqual(p.Write, []string{"notes/a.md"}) || !reflect.DeepEqual(p.Whiteouts, []string{".env", "notes/.env.local"}) {
		t.Fatalf("plan = %+v: notes holds a hidden file, so it is planned entry by entry", p)
	}
}

func TestPlanViewOfAHideOnlyScopeWritesEverythingElse(t *testing.T) {
	// #248's shape: no read, no write. Everything but the hidden paths is writable.
	p := planView(demoEntries, []string{"**/.env*"}, nil, nil)
	want := viewPlan{
		Whiteouts: []string{".env", "notes/.env.local"},
		Write:     []string{".git", "CONTRIBUTING.md", "README.md", "notes/a.md", "parser.py", "tests", "tools"},
	}
	if !reflect.DeepEqual(p, want) {
		t.Fatalf("plan = %+v\nwant %+v", p, want)
	}
}

func TestPlanViewWithNothingHiddenBindsTheRootWhole(t *testing.T) {
	p := planView(demoEntries, nil, nil, nil)
	if !reflect.DeepEqual(p, viewPlan{Write: []string{"."}}) {
		t.Fatalf("plan = %+v, want the root bound read-write", p)
	}
}

func TestCoversNeedsAPatternForEverythingInTheFolder(t *testing.T) {
	for _, c := range []struct {
		pattern, dir string
		want         bool
	}{
		{"notes/**", "notes", true},
		{"**", "notes", true},
		{"notes/*.md", "notes", false},
		{"notes/*", "notes", false}, // only its direct entries, not a file in a subfolder
		{"src/**", "notes", false},
		{"**", ".", true},
		{"parser.py", ".", false},
	} {
		if got := covers([]string{c.pattern}, c.dir); got != c.want {
			t.Errorf("covers(%q, %q) = %v, want %v", c.pattern, c.dir, got, c.want)
		}
	}
}

// A repository's git folder, for the writable .git scope (aiac-intent #271).
var gitEntries = []viewEntry{
	{".env", false}, {".git", true}, {".git/HEAD", false}, {".git/config", false}, {".git/index", false},
	{".git/hooks", true}, {".git/hooks/pre-commit.sample", false}, {".git/objects", true},
	{".git/objects/ab", true}, {".git/objects/ab/cdef", false}, {".git/refs", true}, {".git/refs/heads", true},
	{".git/refs/heads/main", false}, {"README.md", false}, {"parser.py", false},
}

func TestPlanViewOfAHistoryWritingCallBindsGitWholeAndItsHooksAndConfigReadOnly(t *testing.T) {
	// A granted `git commit`: the repository's data is writable, so the commit outlives the call; its hooks and
	// its config are bound read-only on top, after the read-write bind.
	p := planView(gitEntries, []string{"**/.env*"}, []string{"**", ".git/hooks/**", ".git/config"},
		[]string{"parser.py", "README.md", ".git/**"})
	want := viewPlan{
		Whiteouts: []string{".env"},
		Write:     []string{".git", "README.md", "parser.py"},
		Read:      []string{".git/config", ".git/hooks"},
	}
	if !reflect.DeepEqual(p, want) {
		t.Fatalf("plan = %+v\nwant %+v", p, want)
	}
}

func TestPlanViewOfAnotherCallKeepsGitReadOnly(t *testing.T) {
	p := planView(gitEntries, []string{"**/.env*"}, []string{"**"}, []string{"parser.py", "README.md"})
	want := viewPlan{
		Whiteouts: []string{".env"},
		Write:     []string{"README.md", "parser.py"},
		Read:      []string{".git"},
	}
	if !reflect.DeepEqual(p, want) {
		t.Fatalf("plan = %+v\nwant %+v", p, want)
	}
}

func TestAReadGrantWithNoLiteralFolderIsNoException(t *testing.T) {
	// `**` names no path inside a writable pattern: the write grant beats it, as before.
	if got := readExceptions([]string{"**", "**/*.md", ".git/hooks/**", "docs/**"}, []string{".git/**", "parser.py"}); !reflect.DeepEqual(got, []string{".git/hooks/**"}) {
		t.Fatalf("exceptions = %v", got)
	}
}
