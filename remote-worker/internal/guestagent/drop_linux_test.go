//go:build linux

package guestagent

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// dropTree makes a workspace with customer folders, a symlink out of it and the #248 store, and a folder outside
// it that the symlinks point at. None of this needs root.
func dropTree(t *testing.T) (ws, outside string) {
	t.Helper()
	ws, outside = t.TempDir(), t.TempDir()
	for rel, body := range map[string]string{
		"customers/acme/export.csv":           "acme rows\n",
		"customers/acme/deep/more/rows.csv":   "more acme\n",
		"customers/globex/export.csv":         "globex rows\n",
		"customers/northwind-bank/export.csv": "northwind rows\n",
		"parser.py":                           "def parse(): pass\n",
		scopeStore + "/kept":                  "store\n",
	} {
		p := filepath.Join(ws, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(outside, "secret.txt"), []byte("outside\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(ws, "customers", "linked")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(ws, "ext")); err != nil {
		t.Fatal(err)
	}
	return ws, outside
}

func TestDropRemovesTheMatchedFoldersWithEverythingInThem(t *testing.T) {
	ws, outside := dropTree(t)
	n, err := dropMatching(ws, []string{"customers/acme/**"})
	if err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Errorf("removed %d paths, want 1 (customers/acme, whole)", n)
	}
	if exists(t, ws, "customers/acme") {
		t.Error("customers/acme is still there")
	}
	for _, rel := range []string{"customers/globex/export.csv", "customers/northwind-bank/export.csv", "parser.py", scopeStore + "/kept", "customers/linked", "ext"} {
		if !exists(t, ws, rel) {
			t.Errorf("%s was removed; only the matched paths go", rel)
		}
	}
	if !exists(t, outside, "secret.txt") {
		t.Error("a path outside the workspace was removed")
	}
}

func TestDropMatchesFilesByGlob(t *testing.T) {
	ws, _ := dropTree(t)
	if _, err := dropMatching(ws, []string{"customers/*/export.csv"}); err != nil {
		t.Fatal(err)
	}
	for _, rel := range []string{"customers/acme/export.csv", "customers/globex/export.csv", "customers/northwind-bank/export.csv"} {
		if exists(t, ws, rel) {
			t.Errorf("%s is still there", rel)
		}
	}
	if !exists(t, ws, "customers/acme/deep/more/rows.csv") || !exists(t, ws, "customers/globex") {
		t.Error("a path the glob does not match was removed")
	}
}

// A symlink is matched as itself: a match removes the link, never what it points at, and the walk never goes
// through one, so a pattern under it matches nothing.
func TestDropNeverFollowsASymlink(t *testing.T) {
	ws, outside := dropTree(t)
	if _, err := dropMatching(ws, []string{"ext/secret.txt", "ext/**/*.txt", "customers/linked/secret.txt"}); err != nil {
		t.Fatal(err)
	}
	if !exists(t, outside, "secret.txt") {
		t.Fatal("the drop followed a symlink out of the workspace")
	}
	if !exists(t, ws, "ext") || !exists(t, ws, "customers/linked") {
		t.Fatal("a symlink that no pattern matches as itself was removed")
	}
	if _, err := dropMatching(ws, []string{"customers/linked/**", "ext"}); err != nil {
		t.Fatal(err)
	}
	if exists(t, ws, "customers/linked") || exists(t, ws, "ext") {
		t.Error("a matched symlink is still there")
	}
	if b, err := os.ReadFile(filepath.Join(outside, "secret.txt")); err != nil || string(b) != "outside\n" {
		t.Fatalf("removing a symlink changed its target: %q, %v", b, err)
	}
}

// `**` matches everything but the workspace root and the #248 store.
func TestDropNeverRemovesTheStoreOrTheRoot(t *testing.T) {
	ws, outside := dropTree(t)
	if _, err := dropMatching(ws, []string{"**"}); err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(ws)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Name() != scopeStore || !exists(t, ws, scopeStore+"/kept") {
		t.Fatalf("after dropping **, the workspace holds %v; want only the store, as it was", entries)
	}
	if !exists(t, outside, "secret.txt") {
		t.Error("a path outside the workspace was removed")
	}
}

// A path the drop cannot remove stops it with an error. Run as the owner, not root: root removes it anyway.
func TestDropThatCannotRemoveAPathFails(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root removes a path in a read-only folder")
	}
	ws, _ := dropTree(t)
	acme := filepath.Join(ws, "customers", "acme", "deep")
	if err := os.Chmod(acme, 0o555); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(acme, 0o755) })
	if _, err := dropMatching(ws, []string{"customers/acme/**"}); err == nil || !strings.Contains(err.Error(), "customers/acme") {
		t.Fatalf("dropMatching = %v, want an error naming customers/acme", err)
	}
}

// Through the agent: the drop runs first, and the command sees the workspace without what it removed.
func TestAgentDropsBeforeTheCommandRuns(t *testing.T) {
	a := newTestAgent(t)
	ws := a.opts.WorkDir
	for _, rel := range []string{"customers/acme/export.csv", "customers/globex/export.csv"} {
		p := filepath.Join(ws, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("rows\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	out, _, end, errMsg := drive(t, a, Request{
		Command:  "cd " + ws + " && ls customers",
		Drop:     []string{"customers/acme/**"},
		CapBytes: 1 << 20,
	}, nil)
	if errMsg != "" || end.ExitCode != 0 {
		t.Fatalf("end %+v, err %q", end, errMsg)
	}
	if out != "globex\n" {
		t.Fatalf("the command saw customers = %q, want only globex", out)
	}
}

// The failure path through the agent: a drop that cannot remove a path runs no command.
func TestAgentDropThatCannotRemoveRunsNoCommand(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root removes a path in a read-only folder")
	}
	a := newTestAgent(t)
	ws := a.opts.WorkDir
	deep := filepath.Join(ws, "customers", "acme", "deep")
	if err := os.MkdirAll(deep, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(deep, "rows.csv"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(deep, 0o555); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(deep, 0o755) })
	marker := filepath.Join(t.TempDir(), "ran")
	_, _, _, errMsg := drive(t, a, Request{Command: "touch " + marker, Drop: []string{"customers/acme/**"}, CapBytes: 1 << 20}, nil)
	if !strings.HasPrefix(errMsg, "guest-agent: drop: remove customers/acme") {
		t.Fatalf("error %q, want the drop's failure", errMsg)
	}
	if _, err := os.Stat(marker); err == nil {
		t.Fatal("the command ran after its drop failed")
	}
}

// The second guard, for a folder swapped for a symlink between the walk's lstat and its open: the open itself
// refuses a symlink, so neither the walk nor a removal goes through one.
func TestDropOpensNoSymlinkAsAFolder(t *testing.T) {
	ws, _ := dropTree(t)
	rootFD, err := unix.Open(ws, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(rootFD)
	if fd, err := openDirBeneath(rootFD, "ext"); err == nil {
		unix.Close(fd)
		t.Fatal("openDirBeneath opened a symlink to a folder outside the workspace")
	}
	fd, err := openDirBeneath(rootFD, "customers")
	if err != nil {
		t.Fatalf("a real folder: %v", err)
	}
	unix.Close(fd)
}
