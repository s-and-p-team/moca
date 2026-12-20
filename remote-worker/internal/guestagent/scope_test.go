package guestagent

import "testing"

func TestScopeMatch(t *testing.T) {
	cases := []struct {
		pattern, rel string
		want         bool
	}{
		{"**/.env*", ".env", true},
		{"**/.env*", ".env.local", true},
		{"**/.env*", "app/config/.env", true},
		{"**/.env*", "env.txt", false},
		{"notes/**", "notes", true}, // `**` matches zero segments: the folder itself.
		{"notes/**", "notes/a.md", true},
		{"notes/**", "src/notes/a.md", false},
		{"notes/*.md", "notes/a.md", true},
		{"notes/*.md", "notes/sub/a.md", false},
		{"**", "anything/at/all", true},
		{"parser.py", "parser.py", true},
		{"parser.py", "src/parser.py", false},
		{"/notes/**", "notes/x", true}, // A leading slash is the workspace root.
		{"[", "[", false},              // A malformed segment matches nothing.
	}
	for _, c := range cases {
		if got := scopeMatch(c.pattern, c.rel); got != c.want {
			t.Errorf("scopeMatch(%q, %q) = %v, want %v", c.pattern, c.rel, got, c.want)
		}
	}
}

func TestScopeNeverHidesTheStoreOrTheRoot(t *testing.T) {
	for _, rel := range []string{"", ".", scopeStore, scopeStore + "/e0"} {
		if scopeHides([]string{"**"}, rel) {
			t.Errorf("scopeHides(**, %q) = true; the store and the root are never hidden", rel)
		}
	}
	if !scopeHides([]string{"", "**/.env*"}, "a/.env") {
		t.Error("an empty pattern must not stop a later one")
	}
}
