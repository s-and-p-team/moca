//go:build linux

package guestagent

import (
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"
)

// The view is built in its own mount namespace, so each test starts this test binary again, in a new mount
// namespace (as the agent starts the shim), where TestViewChild builds the view, tries the writes and reads,
// and reports what it saw; the parent then checks what reached the real workspace. They need root and
// overlayfs (a privileged Linux container, or the guest's own CI); elsewhere they skip.

const viewChildEnv = "MOCA_TEST_VIEW_CHILD"

// viewReport is what the child saw in the view.
type viewReport struct {
	Listing   []string          `json:"listing"`   // The view's root folder, sorted.
	WriteErrs map[string]string `json:"writeErrs"` // Each attempted write's error ("" when it succeeded).
	Reads     map[string]string `json:"reads"`     // Each attempted read's content, or "ERR: <err>".
	Runs      []string          `json:"runs"`      // Each command's output, then "ERR: <err>" when it failed.
}

func viewWorkspace(t *testing.T) string {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("the view mounts: run as root")
	}
	if data, err := os.ReadFile("/proc/filesystems"); err != nil || !strings.Contains(string(data), "overlay") {
		t.Skip("no overlayfs in this kernel")
	}
	root := t.TempDir()
	for rel, body := range map[string]string{
		".env": "DEMO_TOKEN=fake\n", "parser.py": "v1\n", "README.md": "readme\n",
		"tests/test_parser.py": "test\n", "notes/a.md": "a\n", "notes/.env.local": "X=1\n",
	} {
		p := filepath.Join(root, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

// inView builds the view of root for the scope in a child, tries writes (path → content) and reads, and
// returns what it saw.
func inView(t *testing.T, root string, hide, read, write []string, writes map[string]string, reads []string) viewReport {
	t.Helper()
	return inViewRun(t, root, hide, read, write, writes, reads, nil)
}

// inViewRun is inView, and then it runs each shell command of runs in the view's root, in order.
func inViewRun(t *testing.T, root string, hide, read, write []string, writes map[string]string, reads, runs []string) viewReport {
	t.Helper()
	entries, err := workspaceEntries(root)
	if err != nil {
		t.Fatal(err)
	}
	created, err := makeGrantedPaths(root, write, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { removeIfUntouched(root, created) })
	if entries, err = workspaceEntries(root); err != nil {
		t.Fatal(err)
	}
	dir, err := makeViewDir()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	upper, work, err := makeOverlayLayers(dir)
	if err != nil {
		t.Fatal(err)
	}
	plan := planView(entries, hide, read, write)
	files := writableFiles(root, plan.Write)
	task, _ := json.Marshal(map[string]any{
		"spec":   viewSpec{Root: root, Plan: plan, Base: filepath.Join(dir, "view"), Upper: upper, Work: work},
		"writes": writes, "reads": reads, "runs": runs,
	})
	cmd := exec.Command(os.Args[0], "-test.run=^TestViewChild$", "-test.count=1")
	cmd.Env = append(os.Environ(), viewChildEnv+"="+string(task))
	cmd.SysProcAttr = &syscall.SysProcAttr{Unshareflags: unix.CLONE_NEWNS}
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("child: %v\n%s", err, out)
	}
	line := ""
	for _, l := range strings.Split(string(out), "\n") {
		if strings.HasPrefix(l, "REPORT ") {
			line = strings.TrimPrefix(l, "REPORT ")
		}
	}
	var r viewReport
	if err := json.Unmarshal([]byte(line), &r); err != nil {
		t.Fatalf("no report: %v\n%s", err, out)
	}
	// As runView does when the command ends: the granted files' changes go to the workspace.
	if err := applyFileWrites(root, upper, files, 0, 0); err != nil {
		t.Fatalf("applyFileWrites: %v", err)
	}
	return r
}

// TestViewChild is the child's side: it does nothing unless started by inView.
func TestViewChild(t *testing.T) {
	raw := os.Getenv(viewChildEnv)
	if raw == "" {
		t.Skip("only as inView's child")
	}
	var task struct {
		Spec   viewSpec          `json:"spec"`
		Writes map[string]string `json:"writes"`
		Reads  []string          `json:"reads"`
		Runs   []string          `json:"runs"`
	}
	if err := json.Unmarshal([]byte(raw), &task); err != nil {
		t.Fatal(err)
	}
	if err := buildView(task.Spec); err != nil {
		t.Fatalf("buildView: %v", err)
	}
	r := viewReport{WriteErrs: map[string]string{}, Reads: map[string]string{}}
	names, err := os.ReadDir(task.Spec.Root)
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range names {
		r.Listing = append(r.Listing, n.Name())
	}
	sort.Strings(r.Listing)
	for rel, body := range task.Writes {
		p := filepath.Join(task.Spec.Root, rel)
		_ = os.MkdirAll(filepath.Dir(p), 0o755)
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			r.WriteErrs[rel] = err.Error()
		} else {
			r.WriteErrs[rel] = ""
		}
	}
	for _, rel := range task.Reads {
		if data, err := os.ReadFile(filepath.Join(task.Spec.Root, rel)); err != nil {
			r.Reads[rel] = "ERR: " + err.Error()
		} else {
			r.Reads[rel] = string(data)
		}
	}
	for _, line := range task.Runs {
		cmd := exec.Command("sh", "-c", line)
		cmd.Dir = task.Spec.Root
		out, err := cmd.CombinedOutput()
		entry := string(out)
		if err != nil {
			entry += "ERR: " + err.Error()
		}
		r.Runs = append(r.Runs, entry)
	}
	data, _ := json.Marshal(r)
	os.Stdout.WriteString("REPORT " + string(data) + "\n")
}

func readReal(t *testing.T, root, rel string) (string, bool) {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(root, rel))
	if errors.Is(err, os.ErrNotExist) {
		return "", false
	}
	if err != nil {
		t.Fatal(err)
	}
	return string(data), true
}

// The demo task's scope: read the project, write parser.py and the README, the company policy hides .env files.
var (
	demoHide  = []string{"**/.env*"}
	demoRead  = []string{"**"}
	demoWrite = []string{"parser.py", "README.md"}
)

func TestAChangeToAWritablePathReachesTheWorkspace(t *testing.T) {
	root := viewWorkspace(t)
	r := inView(t, root, demoHide, demoRead, demoWrite, map[string]string{"parser.py": "v2\n"}, nil)
	if r.WriteErrs["parser.py"] != "" {
		t.Fatalf("write parser.py: %s", r.WriteErrs["parser.py"])
	}
	if got, _ := readReal(t, root, "parser.py"); got != "v2\n" {
		t.Fatalf("the workspace's parser.py = %q, want the command's change", got)
	}
}

// aiac-intent #286: a granted file was bound into the view, so `rm` of it failed ("device or resource busy") and
// an agent's throwaway file stayed in the project. It is now removed, in the view and then in the workspace.
func TestARemovalOfAWritableFileReachesTheWorkspace(t *testing.T) {
	root := viewWorkspace(t)
	r := inViewRun(t, root, demoHide, demoRead, []string{"parser.py", "README.md", "scratch.py"},
		map[string]string{"scratch.py": "throwaway\n"}, nil, []string{"rm parser.py && echo removed", "rm scratch.py && echo removed"})
	for i, run := range r.Runs {
		if strings.Contains(run, "ERR") || !strings.Contains(run, "removed") {
			t.Fatalf("run %d in the view: %q, want the removal to succeed", i, run)
		}
	}
	if _, ok := readReal(t, root, "parser.py"); ok {
		t.Fatal("parser.py is still in the workspace after the command removed it")
	}
	if _, ok := readReal(t, root, "scratch.py"); ok {
		t.Fatal("scratch.py, made and removed by the command, is in the workspace")
	}
	if got, _ := readReal(t, root, "README.md"); got != "readme\n" {
		t.Fatalf("README.md = %q, want it untouched", got)
	}
}

// A granted file the command renames away is gone from the workspace; the new name is outside the scope.
func TestARenameOfAWritableFileRemovesItAndKeepsNothingOutsideTheScope(t *testing.T) {
	root := viewWorkspace(t)
	r := inViewRun(t, root, demoHide, demoRead, demoWrite, nil, nil, []string{"mv parser.py elsewhere.py && echo moved"})
	if strings.Contains(r.Runs[0], "ERR") {
		t.Fatalf("mv in the view: %q", r.Runs[0])
	}
	if _, ok := readReal(t, root, "parser.py"); ok {
		t.Fatal("parser.py is still in the workspace after the command moved it")
	}
	if _, ok := readReal(t, root, "elsewhere.py"); ok {
		t.Fatal("elsewhere.py, outside the scope, reached the workspace")
	}
}

func TestAWriteToAReadOnlyPathFails(t *testing.T) {
	root := viewWorkspace(t)
	r := inView(t, root, demoHide, demoRead, demoWrite, map[string]string{"tests/test_parser.py": "changed\n"}, nil)
	if !strings.Contains(r.WriteErrs["tests/test_parser.py"], "read-only file system") {
		t.Fatalf("write tests/test_parser.py: %q, want a read-only error", r.WriteErrs["tests/test_parser.py"])
	}
	if got, _ := readReal(t, root, "tests/test_parser.py"); got != "test\n" {
		t.Fatalf("the workspace's test = %q, want it unchanged", got)
	}
}

func TestAWriteOutsideTheScopeSucceedsInTheViewAndIsGoneAfterwards(t *testing.T) {
	root := viewWorkspace(t)
	r := inView(t, root, demoHide, demoRead, demoWrite, map[string]string{"notes.txt": "x\n"}, []string{"notes.txt"})
	if r.WriteErrs["notes.txt"] != "" || r.Reads["notes.txt"] != "x\n" {
		t.Fatalf("in the view: write %q, read %q; want the write to succeed there", r.WriteErrs["notes.txt"], r.Reads["notes.txt"])
	}
	if _, ok := readReal(t, root, "notes.txt"); ok {
		t.Fatal("notes.txt reached the workspace; want it discarded with the view")
	}
}

func TestAHiddenPathIsAbsentAndNothingOfTheMechanismShows(t *testing.T) {
	root := viewWorkspace(t)
	r := inView(t, root, demoHide, demoRead, demoWrite, nil, []string{".env", "notes/.env.local", "notes/a.md", "parser.py"})
	for _, rel := range []string{".env", "notes/.env.local"} {
		if !strings.Contains(r.Reads[rel], "no such file or directory") {
			t.Errorf("read %s = %q, want absent", rel, r.Reads[rel])
		}
	}
	if r.Reads["notes/a.md"] != "a\n" || r.Reads["parser.py"] != "v1\n" {
		t.Errorf("reads = %v, want the other files as they are", r.Reads)
	}
	want := []string{"README.md", "notes", "parser.py", "tests"}
	if strings.Join(r.Listing, ",") != strings.Join(want, ",") {
		t.Fatalf("the view's root = %v, want %v: no hidden file and no store", r.Listing, want)
	}
	if _, ok := readReal(t, root, ".env"); !ok {
		t.Fatal(".env is gone from the workspace; want it only hidden in the view")
	}
}

func TestAGrantedNewFileReachesTheWorkspaceAndAnUntouchedOneIsRemoved(t *testing.T) {
	root := viewWorkspace(t)
	write := append([]string{"CHANGELOG.md", "draft.md"}, demoWrite...)
	made, err := makeGrantedPaths(root, write, 0, 0)
	if err != nil || len(made) != 2 {
		t.Fatalf("made = %v, %v; want CHANGELOG.md and draft.md", made, err)
	}
	r := inView(t, root, demoHide, demoRead, write, map[string]string{"CHANGELOG.md": "v2\n"}, nil)
	if r.WriteErrs["CHANGELOG.md"] != "" {
		t.Fatalf("write CHANGELOG.md: %s", r.WriteErrs["CHANGELOG.md"])
	}
	removeIfUntouched(root, made)
	if got, _ := readReal(t, root, "CHANGELOG.md"); got != "v2\n" {
		t.Fatalf("CHANGELOG.md = %q, want the new granted file in the workspace", got)
	}
	if _, ok := readReal(t, root, "draft.md"); ok {
		t.Fatal("draft.md stayed; want an untouched granted file removed")
	}
}

func TestAHideOnlyScopeKeepsTheRestWritable(t *testing.T) {
	// #248's shape: only hide. Everything else is writable, and its changes reach the workspace.
	root := viewWorkspace(t)
	r := inView(t, root, demoHide, nil, nil, map[string]string{"notes/a.md": "a2\n", "tests/test_parser.py": "t2\n"}, []string{".env"})
	if r.WriteErrs["notes/a.md"] != "" || r.WriteErrs["tests/test_parser.py"] != "" {
		t.Fatalf("writes = %v, want both to succeed", r.WriteErrs)
	}
	if !strings.Contains(r.Reads[".env"], "no such file or directory") {
		t.Fatalf("read .env = %q, want absent", r.Reads[".env"])
	}
	if a, _ := readReal(t, root, "notes/a.md"); a != "a2\n" {
		t.Fatalf("notes/a.md = %q, want the change in the workspace", a)
	}
	if tp, _ := readReal(t, root, "tests/test_parser.py"); tp != "t2\n" {
		t.Fatalf("tests/test_parser.py = %q, want the change in the workspace", tp)
	}
}

// gitWorkspace is viewWorkspace as a git repository with one commit.
func gitWorkspace(t *testing.T) string {
	t.Helper()
	root := viewWorkspace(t)
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("no git")
	}
	for _, line := range []string{"git init -q -b main", "git add parser.py README.md", git + " commit -q -m first"} {
		cmd := exec.Command("sh", "-c", line)
		cmd.Dir = root
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("%s: %v\n%s", line, err, out)
		}
	}
	return root
}

const git = "git -c user.name=agent -c user.email=agent@example.com"

// The scope of a call that writes the repository's history (aiac-intent #271).
var (
	historyRead  = []string{"**", ".git/hooks/**", ".git/config"}
	historyWrite = []string{"parser.py", "README.md", ".git/**"}
)

func TestAGrantedAddAndCommitInTwoScopedCallsMakeOneCommitThatAThirdCallSees(t *testing.T) {
	root := gitWorkspace(t)
	inViewRun(t, root, demoHide, historyRead, historyWrite, map[string]string{"parser.py": "v2\n"}, nil,
		[]string{"git add parser.py"})
	r := inViewRun(t, root, demoHide, historyRead, historyWrite, nil, nil, []string{git + " commit -q -m fix"})
	if strings.Contains(r.Runs[0], "ERR") {
		t.Fatalf("commit: %s", r.Runs[0])
	}
	// The third call has no grant to write the history: it reads .git, and sees the commit.
	r = inViewRun(t, root, demoHide, demoRead, demoWrite, nil, nil, []string{"git log --oneline", "git status --short"})
	if !strings.Contains(r.Runs[0], "fix") || !strings.Contains(r.Runs[0], "first") {
		t.Fatalf("git log = %q, want the commit of the second call", r.Runs[0])
	}
}

func TestAHistoryWritingCallCannotChangeTheHooksOrTheConfig(t *testing.T) {
	root := gitWorkspace(t)
	r := inViewRun(t, root, demoHide, historyRead, historyWrite,
		map[string]string{".git/hooks/pre-commit": "#!/bin/sh\n", ".git/config": "[core]\n\thooksPath = /tmp\n"}, nil,
		[]string{"git config core.hooksPath /tmp"})
	for _, rel := range []string{".git/hooks/pre-commit", ".git/config"} {
		if r.WriteErrs[rel] == "" {
			t.Fatalf("a write of %s succeeded; want it read-only", rel)
		}
	}
	if !strings.Contains(r.Runs[0], "ERR") {
		t.Fatalf("git config succeeded: %q", r.Runs[0])
	}
	if _, ok := readReal(t, root, ".git/hooks/pre-commit"); ok {
		t.Fatal("the hook reached the workspace")
	}
}

func TestAnotherCallSeesGitReadOnly(t *testing.T) {
	root := gitWorkspace(t)
	r := inViewRun(t, root, demoHide, demoRead, demoWrite, map[string]string{"parser.py": "v3\n"}, nil,
		[]string{"git add parser.py"})
	if !strings.Contains(r.Runs[0], "ERR") {
		t.Fatalf("git add succeeded with .git read-only: %q", r.Runs[0])
	}
}

func TestAHistoryWritingCallStillCannotAddAHiddenFile(t *testing.T) {
	root := gitWorkspace(t)
	r := inViewRun(t, root, demoHide, historyRead, historyWrite, nil, nil, []string{"git add -f .env"})
	if !strings.Contains(r.Runs[0], "ERR") {
		t.Fatalf("git add of the hidden .env succeeded: %q", r.Runs[0])
	}
}
