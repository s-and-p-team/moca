//go:build linux

package guestagent

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"testing"

	"golang.org/x/sys/unix"
)

// The store is root's, so these run as root (a Linux container, or the guest's own CI); elsewhere they skip.
func scopeRoot(t *testing.T) string {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("the scope store is root's: run as root")
	}
	root := t.TempDir()
	write := func(rel, body string) {
		p := filepath.Join(root, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write(".env", "DEMO_TOKEN=fake\n")
	write("parser.py", "def parse(): pass\n")
	write("notes/a.md", "secret notes\n")
	write("config/.env.local", "X=1\n")
	return root
}

func exists(t *testing.T, root, rel string) bool {
	t.Helper()
	_, err := os.Lstat(filepath.Join(root, rel))
	return err == nil
}

func TestHideScopeLeavesOutTheMatchedPathsAndRestoreBringsThemBack(t *testing.T) {
	root := scopeRoot(t)
	n, err := hideScope(root, []string{"**/.env*", "notes/**"})
	if err != nil {
		t.Fatal(err)
	}
	if n != 3 {
		t.Fatalf("hid %d paths, want 3 (.env, config/.env.local, notes)", n)
	}
	for _, rel := range []string{".env", "config/.env.local", "notes", "notes/a.md"} {
		if exists(t, root, rel) {
			t.Errorf("%s is still in view", rel)
		}
	}
	if b, err := os.ReadFile(filepath.Join(root, "parser.py")); err != nil || string(b) != "def parse(): pass\n" {
		t.Errorf("parser.py = %q, %v; a path outside the scope must read as before", b, err)
	}
	st, err := os.Lstat(filepath.Join(root, scopeStore))
	if err != nil || st.Mode().Perm() != 0o700 {
		t.Fatalf("the store: %v, %v; want a 0700 folder", st, err)
	}
	if err := restoreScope(root, 0, 0); err != nil {
		t.Fatal(err)
	}
	if b, err := os.ReadFile(filepath.Join(root, "notes/a.md")); err != nil || string(b) != "secret notes\n" {
		t.Errorf("notes/a.md after restore = %q, %v", b, err)
	}
	if !exists(t, root, ".env") || !exists(t, root, "config/.env.local") {
		t.Error("a hidden file did not come back")
	}
	if exists(t, root, scopeStore) {
		t.Error("the empty store must be removed")
	}
}

func TestRestoreNeverOverwritesWhatACommandMadeAtAHiddenPlace(t *testing.T) {
	root := scopeRoot(t)
	if _, err := hideScope(root, []string{".env"}); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, ".env"), []byte("new\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := restoreScope(root, 0, 0); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(filepath.Join(root, ".env")); string(b) != "new\n" {
		t.Errorf(".env = %q; the command's file must stay", b)
	}
	if !exists(t, root, filepath.Join(scopeStore, "e0")) {
		t.Error("the hidden .env must stay in the store, for a later restore")
	}
}

func TestRestoreRefusesAStoreThatIsNotRootsOwn(t *testing.T) {
	root := scopeRoot(t)
	if err := os.Mkdir(filepath.Join(root, scopeStore), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := restoreScope(root, 0, 0); err == nil {
		t.Fatal("a 0755 store must be refused")
	}
}

func TestRestoreIsNotSteeredByASymlinkedFolder(t *testing.T) {
	root := scopeRoot(t)
	if _, err := hideScope(root, []string{"config/.env.local"}); err != nil {
		t.Fatal(err)
	}
	elsewhere := t.TempDir()
	if err := os.RemoveAll(filepath.Join(root, "config")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(elsewhere, filepath.Join(root, "config")); err != nil {
		t.Fatal(err)
	}
	_ = restoreScope(root, 0, 0)
	if exists(t, elsewhere, ".env.local") {
		t.Fatal("restore followed the symlink out of the workspace")
	}
	if !exists(t, root, filepath.Join(scopeStore, "e0")) {
		t.Error("the entry must stay in the store")
	}
}

func TestHideScopeWithNoMatchMakesNoStore(t *testing.T) {
	root := scopeRoot(t)
	if n, err := hideScope(root, []string{"nothing/**"}); err != nil || n != 0 {
		t.Fatalf("hideScope = %d, %v", n, err)
	}
	if exists(t, root, scopeStore) {
		t.Error("no store without a hidden path")
	}
}

// hideScope is #248's way of hiding a path, kept to make the store a dead #248 VM could leave, which
// restoreScope still undoes. It moves each workspace path that a pattern matches into the store, and returns how many. A matched
// folder moves whole. The store must not exist (restoreScope ran first).
func hideScope(root string, patterns []string) (int, error) {
	var rels []string
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(root, p)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		if rel == scopeStore {
			return fs.SkipDir
		}
		if scopeHides(patterns, rel) {
			rels = append(rels, rel)
			if d.IsDir() {
				return fs.SkipDir // The folder moves whole.
			}
		}
		return nil
	})
	if err != nil || len(rels) == 0 {
		return 0, err
	}
	rootFD, err := unix.Open(root, unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return 0, err
	}
	defer unix.Close(rootFD)
	if err := unix.Mkdirat(rootFD, scopeStore, 0o700); err != nil {
		return 0, fmt.Errorf("make the store: %w", err)
	}
	store, err := openStore(rootFD)
	if err != nil {
		return 0, err
	}
	defer unix.Close(store)
	if err := unix.Fchownat(rootFD, scopeStore, 0, 0, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return 0, err
	}
	var entries []scopeEntry
	for i, rel := range rels {
		e := scopeEntry{Name: "e" + strconv.Itoa(i), Rel: rel}
		entries = append(entries, e)
		// The manifest names the entry before it moves, so a crash between the two leaves nothing unrecorded.
		if err := writeManifest(store, entries); err != nil {
			return i, err
		}
		parent, base, err := openParent(rootFD, rel)
		if err != nil {
			return i, err
		}
		err = unix.Renameat(parent, base, store, e.Name)
		unix.Close(parent)
		if err != nil {
			return i, fmt.Errorf("move %s: %w", rel, err)
		}
	}
	return len(rels), nil
}
