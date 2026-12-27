//go:build linux

package guestagent

import (
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"testing"

	"golang.org/x/sys/unix"
)

// One walk for a scoped command (aiac-intent #276): scopedWorkspaceEntries with normalise does what
// normaliseWorkspace and then workspaceEntries did, and without it lists the same and changes nothing.

// walkTree makes a workspace with what the ownership pass exists for: a root-owned file and folder, a setuid
// file, a device node, a symlink out of the workspace, a mount inside it with a root-owned file, and the store.
func walkTree(t *testing.T) string {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("needs root: the walk chowns, mknods and mounts")
	}
	ws := t.TempDir()
	for _, d := range []string{"src", "src/deep", "mnt", scopeStore} {
		if err := os.Mkdir(filepath.Join(ws, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for rel, mode := range map[string]os.FileMode{"parser.py": 0o644, "src/deep/a.py": 0o600, "run.sh": 0o755 | os.ModeSetuid} {
		p := filepath.Join(ws, rel)
		if err := os.WriteFile(p, []byte("x\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(p, mode); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(ws, scopeStore, "kept"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := unix.Mknod(filepath.Join(ws, "null"), unix.S_IFCHR|0o666, int(unix.Mkdev(1, 3))); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/etc/passwd", filepath.Join(ws, "out")); err != nil {
		t.Fatal(err)
	}
	if err := unix.Mount("tmpfs", filepath.Join(ws, "mnt"), "tmpfs", 0, "size=1m"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = unix.Unmount(filepath.Join(ws, "mnt"), unix.MNT_DETACH) })
	if err := os.WriteFile(filepath.Join(ws, "mnt", "inner"), []byte("x\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	return ws
}

// owners is each listed entry's owner and mode, by its relative path, plus the workspace root's.
func owners(t *testing.T, ws string, entries []viewEntry) map[string][3]uint32 {
	t.Helper()
	m := map[string][3]uint32{}
	for _, rel := range append([]string{"."}, rels(entries)...) {
		var st unix.Stat_t
		if err := unix.Lstat(filepath.Join(ws, rel), &st); err != nil {
			t.Fatal(err)
		}
		m[rel] = [3]uint32{st.Uid, st.Gid, st.Mode & 0o7777}
	}
	return m
}

func rels(entries []viewEntry) []string {
	var out []string
	for _, e := range entries {
		out = append(out, e.Rel)
	}
	sort.Strings(out)
	return out
}

func TestOneWalkDoesWhatNormaliseThenListDid(t *testing.T) {
	two, one := walkTree(t), walkTree(t)
	if _, err := normaliseWorkspace(two, 7000, 7000); err != nil {
		t.Fatal(err)
	}
	before, err := workspaceEntries(two)
	if err != nil {
		t.Fatal(err)
	}
	after, err := scopedWorkspaceEntries(one, 7000, 7000, true)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(rels(after), rels(before)) {
		t.Fatalf("listing: one walk %v, two walks %v", rels(after), rels(before))
	}
	if got, want := owners(t, one, after), owners(t, two, before); !reflect.DeepEqual(got, want) {
		t.Fatalf("owners and modes: one walk %v, two walks %v", got, want)
	}
	for _, want := range []string{"mnt/inner", "out", "src/deep/a.py"} {
		if !contains(rels(after), want) {
			t.Errorf("%s is not listed", want)
		}
	}
	for _, gone := range []string{"null", scopeStore, scopeStore + "/kept"} {
		if contains(rels(after), gone) {
			t.Errorf("%s is listed", gone)
		}
	}
	if _, err := os.Lstat(filepath.Join(one, "null")); !os.IsNotExist(err) {
		t.Errorf("the device node is still there: %v", err)
	}
	if uid, _, _ := statOwner(t, filepath.Join(one, "mnt", "inner")); uid != 0 {
		t.Errorf("a file on another filesystem was handed over (uid %d)", uid)
	}
	if uid, _, _ := statOwner(t, filepath.Join(one, scopeStore, "kept")); uid != 0 {
		t.Errorf("the store was handed over (uid %d)", uid)
	}
	if uid, _, _ := statOwner(t, "/etc/passwd"); uid != 0 {
		t.Errorf("the walk followed a symlink out of the workspace (/etc/passwd uid %d)", uid)
	}
}

func TestOneWalkWithoutNormaliseOnlyLists(t *testing.T) {
	ws := walkTree(t)
	listed, err := workspaceEntries(ws)
	if err != nil {
		t.Fatal(err)
	}
	was := owners(t, ws, listed)
	got, err := scopedWorkspaceEntries(ws, 7000, 7000, false)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(rels(got), rels(listed)) {
		t.Fatalf("listing: %v, want %v", rels(got), rels(listed))
	}
	if now := owners(t, ws, got); !reflect.DeepEqual(now, was) {
		t.Fatalf("the walk changed owners or modes: %v, was %v", now, was)
	}
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}
