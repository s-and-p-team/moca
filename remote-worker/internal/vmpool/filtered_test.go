package vmpool

import (
	"context"
	"encoding/json"
	"io"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	ga "github.com/rossoctl/moca/remote-worker/internal/guestagent"
)

// The demo's filter spec (contract C1) and a result for it as the guest sends it.
const testFilterSpec = `{
  "files": [
    {"pattern": "**/.env*", "outcome": "brokered", "kind": "env", "credentials": {"COMPANY_API_TOKEN": "company-api"}},
    {"pattern": "**/*.pem", "outcome": "blocked", "kind": "file"}
  ],
  "credentials": {
    "company-api": {"host": "api.example.internal:443", "header": "Authorization", "scheme": "Bearer"}
  }
}`

const testPEM = "-----BEGIN OPENSSH PRIVATE KEY-----\nAAAAsecret\n-----END OPENSSH PRIVATE KEY-----\n"

func testFilterResult(t *testing.T, files ...ga.FilteredFile) []byte {
	t.Helper()
	if files == nil {
		files = []ga.FilteredFile{
			{Path: "deploy/deploy_key.pem", Outcome: "blocked", Kind: "file", Bytes: []byte(testPEM)},
			{Path: ".env", Outcome: "brokered", Kind: "env", Bytes: []byte("COMPANY_API_TOKEN=tok-123\n"),
				Credentials: map[string]string{"COMPANY_API_TOKEN": "company-api"}},
		}
	}
	b, err := json.Marshal(ga.FilterResult{Files: files})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// filterPool is testPool with its FilteredRoot, and a guest that answers a filter with result.
func filterPool(t *testing.T, result []byte) (Pool, *fakeLauncher, *fakeClock, string, *atomic.Int32) {
	t.Helper()
	p, lc, clk := testPool(t)
	root := p.(*pool).cfg.FilteredRoot
	var runs atomic.Int32
	lc.setRunFn(func(_ *fakeVM, c Command, _ Sink) (Result, error) {
		runs.Add(1)
		if c.Kind != ExecKindFilter {
			return Result{}, nil
		}
		if string(c.Stdin) != testFilterSpec {
			t.Errorf("the guest got stdin %q, want the spec", c.Stdin)
		}
		return Result{Filtered: result}, nil
	})
	return p, lc, clk, root, &runs
}

func execFilter(p Pool, key string) (Result, error) {
	return p.Exec(context.Background(), key, Exec{Kind: ExecKindFilter, Stdin: []byte(testFilterSpec)}, &capturingSink{})
}

func modeOf(t *testing.T, p string) fs.FileMode {
	t.Helper()
	fi, err := os.Lstat(p)
	if err != nil {
		t.Fatal(err)
	}
	return fi.Mode()
}

func TestAFilterExecWritesTheRunsStoreAsC3(t *testing.T) {
	p, _, _, root, runs := filterPool(t, testFilterResult(t))
	res, err := execFilter(p, "run-a")
	if err != nil {
		t.Fatal(err)
	}
	if res.ExitCode != 0 || res.Filtered != nil || runs.Load() != 1 {
		t.Fatalf("res = %+v, runs = %d; want exit 0, no result leaving the pool, one guest run", res, runs.Load())
	}
	dir := filepath.Join(root, "run-a")
	if m := modeOf(t, dir); !m.IsDir() || m.Perm() != 0o700 {
		t.Errorf("store mode = %v, want a 0700 directory", m)
	}
	for _, rel := range []string{"manifest.json", "files/.env", "files/deploy/deploy_key.pem"} {
		if m := modeOf(t, filepath.Join(dir, rel)); !m.IsRegular() || m.Perm() != 0o600 {
			t.Errorf("%s mode = %v, want a 0600 file", rel, m)
		}
	}
	for _, rel := range []string{"files", "files/deploy"} {
		if m := modeOf(t, filepath.Join(dir, rel)); m.Perm() != 0o700 {
			t.Errorf("%s mode = %v, want 0700", rel, m)
		}
	}
	if b, _ := os.ReadFile(filepath.Join(dir, "files/.env")); string(b) != "COMPANY_API_TOKEN=tok-123\n" {
		t.Errorf("files/.env = %q", b)
	}
	if b, _ := os.ReadFile(filepath.Join(dir, "files/deploy/deploy_key.pem")); string(b) != testPEM {
		t.Errorf("files/deploy/deploy_key.pem = %q", b)
	}
	// Exactly the contract's manifest.
	want := `{
	  "files": [
	    {"path": ".env", "outcome": "brokered", "kind": "env"},
	    {"path": "deploy/deploy_key.pem", "outcome": "blocked", "kind": "file"}
	  ],
	  "credentials": {
	    "company-api": {"file": ".env", "key": "COMPANY_API_TOKEN",
	                    "host": "api.example.internal:443", "header": "Authorization", "scheme": "Bearer"}
	  }
	}`
	got, err := os.ReadFile(filepath.Join(dir, "manifest.json"))
	if err != nil {
		t.Fatal(err)
	}
	var g, w any
	if err := json.Unmarshal(got, &g); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal([]byte(want), &w); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(g, w) {
		t.Fatalf("manifest.json =\n%s\nwant\n%s", got, want)
	}
	if ents, _ := os.ReadDir(root); len(ents) != 1 {
		t.Errorf("FilteredRoot holds %d entries, want only the store (no half-written one)", len(ents))
	}
}

// A second filter of the same run (its marker lost, a retried turn) never reaches the guest: it would read the
// stand-ins and lose the originals.
func TestAFilterOfAFilteredRunRunsNothing(t *testing.T) {
	p, _, _, root, runs := filterPool(t, testFilterResult(t))
	if _, err := execFilter(p, "run-a"); err != nil {
		t.Fatal(err)
	}
	before, _ := os.ReadFile(filepath.Join(root, "run-a", "files/.env"))
	if _, err := execFilter(p, "run-a"); err != nil {
		t.Fatalf("second filter: %v", err)
	}
	if runs.Load() != 1 {
		t.Fatalf("the guest ran %d filters, want 1", runs.Load())
	}
	if after, _ := os.ReadFile(filepath.Join(root, "run-a", "files/.env")); string(after) != string(before) {
		t.Fatalf("the store changed: %q -> %q", before, after)
	}
}

// The guest is not trusted: a result the spec does not account for fails the Exec, and leaves no store.
func TestAFilterRefusesAResultTheSpecDoesNotAccountFor(t *testing.T) {
	env := func(path string, creds map[string]string) ga.FilteredFile {
		return ga.FilteredFile{Path: path, Outcome: "brokered", Kind: "env", Bytes: []byte("X=1\n"), Credentials: creds}
	}
	for name, result := range map[string][]byte{
		"escaping path":   testFilterResult(t, env("../.env", nil)),
		"absolute path":   testFilterResult(t, env("/etc/.env", nil)),
		"unclean path":    testFilterResult(t, env("a/./.env", nil)),
		"unmatched path":  testFilterResult(t, env("app.py", nil)),
		"wrong outcome":   testFilterResult(t, ga.FilteredFile{Path: "k.pem", Outcome: "brokered", Kind: "file"}),
		"foreign NAME":    testFilterResult(t, env(".env", map[string]string{"OTHER": "company-api"})),
		"duplicate path":  testFilterResult(t, env(".env", nil), env(".env", nil)),
		"no result":       nil,
		"undecodable":     []byte("{"),
		"unknown field":   []byte(`{"files":[],"extra":1}`),
		"file under file": testFilterResult(t, env("a/.env", nil), env("a/.env/.env", nil)),
	} {
		t.Run(name, func(t *testing.T) {
			p, _, _, root, _ := filterPool(t, result)
			_, err := execFilter(p, "run-a")
			if ReasonOf(err) != RefuseFilter {
				t.Fatalf("err = %v, want a %s refusal", err, RefuseFilter)
			}
			if ents, _ := os.ReadDir(root); len(ents) != 0 {
				t.Fatalf("FilteredRoot holds %v after a refused filter", ents)
			}
		})
	}
}

// A credential a blocked file's rule names is never listed, so nothing can lend it, even if a brokered file
// names it too.
func TestAFilterStoreNeverListsABlockedFilesCredential(t *testing.T) {
	spec, err := ga.ParseFilterSpec([]byte(`{
	  "files": [
	    {"pattern": "deploy/.env", "outcome": "blocked", "kind": "env", "credentials": {"DEPLOY_TOKEN": "deploy"}},
	    {"pattern": "**/.env", "outcome": "brokered", "kind": "env", "credentials": {"DEPLOY_TOKEN": "deploy", "COMPANY_API_TOKEN": "company-api"}}
	  ],
	  "credentials": {
	    "deploy": {"host": "deploy.internal:443", "header": "Authorization", "scheme": "Bearer"},
	    "company-api": {"host": "api.example.internal:443", "header": "Authorization", "scheme": "Bearer"}
	  }
	}`))
	if err != nil {
		t.Fatal(err)
	}
	m, _, err := filterStore(spec, testFilterResult(t,
		ga.FilteredFile{Path: "deploy/.env", Outcome: "blocked", Kind: "env", Bytes: []byte("DEPLOY_TOKEN=d\n")},
		ga.FilteredFile{Path: ".env", Outcome: "brokered", Kind: "env", Bytes: []byte("DEPLOY_TOKEN=d\nCOMPANY_API_TOKEN=c\n"),
			Credentials: map[string]string{"DEPLOY_TOKEN": "deploy", "COMPANY_API_TOKEN": "company-api"}},
	))
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := m.Credentials["deploy"]; ok || len(m.Credentials) != 1 {
		t.Fatalf("credentials = %+v; only company-api, never the blocked file's deploy", m.Credentials)
	}
}

func TestAFilterIsRefusedBeforeAnyVMForABadSpecOrALease(t *testing.T) {
	p, lc, _, _, runs := filterPool(t, testFilterResult(t))
	if _, err := p.Exec(context.Background(), "run-a", Exec{Kind: ExecKindFilter, Stdin: []byte(`{"files":[{"pattern":"x"}]}`)}, &capturingSink{}); ReasonOf(err) != RefuseFilter {
		t.Fatalf("a bad spec: err = %v, want %s", err, RefuseFilter)
	}
	if _, err := p.Exec(context.Background(), "run-a", Exec{Kind: ExecKindFilter, Mode: ModeLease, Stdin: []byte(testFilterSpec)}, &capturingSink{}); ReasonOf(err) != RefuseFilter {
		t.Fatalf("a lease filter: err = %v, want %s", err, RefuseFilter)
	}
	if runs.Load() != 0 || lc.createdCount() != 0 {
		t.Fatalf("a refused filter ran %d guest(s) and restored %d VM(s)", runs.Load(), lc.createdCount())
	}
}

// The store goes with the run's workspace: on a Release, on a Reclaim, and on the idle sweep.
func TestTheFilteredStoreIsRemovedWithTheWorkspace(t *testing.T) {
	for name, remove := range map[string]func(p Pool, clk *fakeClock){
		"release": func(p Pool, _ *fakeClock) { _, _ = p.Release(context.Background(), "run-a") },
		"reclaim": func(p Pool, _ *fakeClock) { _ = p.Reclaim(context.Background(), "run-a") },
		"idle sweep": func(p Pool, clk *fakeClock) {
			clk.Advance(p.(*pool).cfg.WorkspaceIdle + time.Minute)
			p.(*pool).sweep(clk.Now())
		},
	} {
		t.Run(name, func(t *testing.T) {
			p, lc, clk, root, _ := filterPool(t, testFilterResult(t))
			var ws string
			lc.setBeforeRestore(func(r RestoreRequest) { ws = r.WorkspaceDir })
			if _, err := execFilter(p, "run-a"); err != nil {
				t.Fatal(err)
			}
			store := filepath.Join(root, "run-a")
			if _, err := os.Stat(store); err != nil {
				t.Fatalf("no store: %v", err)
			}
			remove(p, clk)
			waitGone(t, ws)
			waitGone(t, store)
			waitForValue(t, "FilteredRoot empty", func() int {
				ents, _ := os.ReadDir(root)
				return len(ents)
			}, 0)
		})
	}
}

// What a previous worker left under FilteredRoot (a tombstone, a half-written store) is removed at start; a
// store is kept.
func TestTheStartupSweepRemovesFilteredLeftoversOnly(t *testing.T) {
	root := t.TempDir()
	for _, d := range []string{tombstonePrefix + "run-a-1-1", filteredWritingPrefix + "run-b-123", "run-c"} {
		if err := os.MkdirAll(filepath.Join(root, d, "files"), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	clk := newFakeClock()
	lc := newFakeLauncher()
	p, err := New(Config{VMM: lc.Kind(), SnapshotDir: t.TempDir(), WorkspaceRoot: t.TempDir(), FilteredRoot: root,
		MaxRuns: 16, MaxCommittedBytes: 32 << 30}, lc, clk)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = p.Close() })
	waitGone(t, filepath.Join(root, tombstonePrefix+"run-a-1-1"))
	waitGone(t, filepath.Join(root, filteredWritingPrefix+"run-b-123"))
	if _, err := os.Stat(filepath.Join(root, "run-c")); err != nil {
		t.Fatalf("a store was removed at start: %v", err)
	}
}

func TestFilteredRootMustBeOutsideTheWorkspaces(t *testing.T) {
	ws := t.TempDir()
	for _, f := range []string{ws, filepath.Join(ws, "filtered"), filepath.Dir(ws), "relative/filtered"} {
		if err := checkFilteredRoot(f, ws); err == nil {
			t.Errorf("FilteredRoot %q beside WorkspaceRoot %q accepted", f, ws)
		}
	}
	if err := checkFilteredRoot(t.TempDir(), ws); err != nil {
		t.Errorf("a separate FilteredRoot refused: %v", err)
	}
}

func TestNormalizeDefaultsTheFilteredRoot(t *testing.T) {
	c := Config{VMM: FakeVMM, SnapshotDir: "/s", WorkspaceRoot: "/w", MaxRuns: 1, MaxCommittedBytes: 1 << 40}
	if err := c.Normalize(); err != nil {
		t.Fatal(err)
	}
	if c.FilteredRoot != DefaultFilteredRoot {
		t.Fatalf("FilteredRoot = %q, want %q", c.FilteredRoot, DefaultFilteredRoot)
	}
}

// The wire: the guest's KindResult frames are joined into Result.Filtered for a filter, refused on any other
// kind, and bounded.
func TestRunOverConnCollectsAFiltersResult(t *testing.T) {
	result := []byte(strings.Repeat("r", ga.MaxFrame+10))
	var gotReq ga.Request
	conn := fakeGuest(t, func(rw io.ReadWriteCloser, req ga.Request) {
		gotReq = req
		_ = ga.WriteFrame(rw, ga.KindResult, result[:ga.MaxFrame])
		_ = ga.WriteFrame(rw, ga.KindResult, result[ga.MaxFrame:])
		_ = ga.WriteJSON(rw, ga.KindEnd, ga.End{})
	})
	res, err := runOverConn(context.Background(), conn, Command{Kind: ExecKindFilter, Stdin: []byte("{}"), TimeoutS: 30}, &capturingSink{}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if string(res.Filtered) != string(result) {
		t.Fatalf("Filtered has %d bytes, want %d", len(res.Filtered), len(result))
	}
	if gotReq.Kind != ga.RequestKindFilter || gotReq.Process != nil || !gotReq.HasStdin {
		t.Fatalf("request = %+v; want kind filter, no process, stdin", gotReq)
	}

	conn = fakeGuest(t, func(rw io.ReadWriteCloser, _ ga.Request) {
		_ = ga.WriteFrame(rw, ga.KindResult, []byte("x"))
		_ = ga.WriteJSON(rw, ga.KindEnd, ga.End{})
	})
	if _, err := runOverConn(context.Background(), conn, Command{Command: "true", TimeoutS: 30}, &capturingSink{}, time.Now()); ReasonOf(err) != RefuseShortResponse {
		t.Fatalf("a result on a command: err = %v, want %s", err, RefuseShortResponse)
	}

	conn = fakeGuest(t, func(rw io.ReadWriteCloser, _ ga.Request) {
		chunk := make([]byte, ga.MaxFrame)
		for i := 0; i <= maxFilterResultBytes/ga.MaxFrame; i++ {
			if ga.WriteFrame(rw, ga.KindResult, chunk) != nil {
				return
			}
		}
		_ = ga.WriteJSON(rw, ga.KindEnd, ga.End{})
	})
	if _, err := runOverConn(context.Background(), conn, Command{Kind: ExecKindFilter, TimeoutS: 30}, &capturingSink{}, time.Now()); ReasonOf(err) != RefuseShortResponse {
		t.Fatalf("a result past the bound: err = %v, want %s", err, RefuseShortResponse)
	}
}

// End to end against the real agent: the guest's rewrite and the host's store agree with each other.
func TestRunOverConnAgainstTheAgentFiltersAndTheStoreHoldsTheOriginals(t *testing.T) {
	work := t.TempDir()
	if err := os.WriteFile(filepath.Join(work, ".env"), []byte("# api\nCOMPANY_API_TOKEN=tok-123\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(work, "deploy"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(work, "deploy/deploy_key.pem"), []byte(testPEM), 0o600); err != nil {
		t.Fatal(err)
	}
	a, err := ga.NewAgent(ga.AgentOptions{WorkDir: work})
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	host, guest := net.Pipe()
	go func() { _ = a.ServeConn(guest) }()
	var out capturingSink
	res, err := runOverConn(context.Background(), host, Command{Kind: ExecKindFilter, Stdin: []byte(testFilterSpec), TimeoutS: 30, CapBytes: OutputCapBytes}, &out, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out.out(), "tok-123") {
		t.Fatal("an original reached stdout")
	}
	spec, _ := ga.ParseFilterSpec([]byte(testFilterSpec))
	m, files, err := filterStore(spec, res.Filtered)
	if err != nil {
		t.Fatal(err)
	}
	if len(m.Files) != 2 || m.Credentials["company-api"].Key != "COMPANY_API_TOKEN" || m.Credentials["company-api"].File != ".env" {
		t.Fatalf("manifest = %+v", m)
	}
	if string(files[0].Bytes) != "# api\nCOMPANY_API_TOKEN=tok-123\n" {
		t.Fatalf("original .env = %q", files[0].Bytes)
	}
	if b, _ := os.ReadFile(filepath.Join(work, ".env")); string(b) != "# api\nCOMPANY_API_TOKEN=stand-in\n" {
		t.Fatalf("the workspace's .env = %q", b)
	}
}
