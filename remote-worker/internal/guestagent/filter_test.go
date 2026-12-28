//go:build unix

package guestagent

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"io"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"syscall"
	"testing"
)

// The demo's filter spec (contract C1).
const demoFilterSpec = `{
  "files": [
    {"pattern": "**/.env*", "outcome": "brokered", "kind": "env", "credentials": {"COMPANY_API_TOKEN": "company-api"}},
    {"pattern": "**/*.pem", "outcome": "blocked", "kind": "file"}
  ],
  "credentials": {
    "company-api": {"host": "api.example.internal:443", "header": "Authorization", "scheme": "Bearer"}
  }
}`

// demoPEM is a throwaway private key, made when the tests run and never stored in the repo: an ed25519 key in a PEM
// block with OpenSSH's header, the shape of the demo's deploy key. Only its shape matters to the filter.
var demoPEM = newThrowawayKeyPEM()

func newThrowawayKeyPEM() string {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		panic(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		panic(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "OPENSSH PRIVATE KEY", Bytes: der}))
}

func mustSpec(t *testing.T, s string) FilterSpec {
	t.Helper()
	spec, err := ParseFilterSpec([]byte(s))
	if err != nil {
		t.Fatal(err)
	}
	return spec
}

func writeFile(t *testing.T, root, rel, body string, mode fs.FileMode) string {
	t.Helper()
	p := filepath.Join(root, rel)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(body), mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(p, mode); err != nil { // past the umask
		t.Fatal(err)
	}
	return p
}

func readFile(t *testing.T, p string) string {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestEnvStandInKeepsNamesAndCommentsAndReplacesEveryValue(t *testing.T) {
	in := "# the company API\nCOMPANY_API_TOKEN=tok-123\n\nexport OTHER = \"two words\"\nMULTI=\"line one\nline=two\nend\"\nnot a name line\nAFTER='x'\n"
	out, found := envStandIn([]byte(in), map[string]string{"COMPANY_API_TOKEN": "company-api", "ABSENT": "other"})
	want := "# the company API\nCOMPANY_API_TOKEN=stand-in\n\nexport OTHER=stand-in\nMULTI=stand-in\nAFTER=stand-in\n"
	if string(out) != want {
		t.Fatalf("stand-in =\n%q\nwant\n%q", out, want)
	}
	if !reflect.DeepEqual(found, map[string]string{"COMPANY_API_TOKEN": "company-api"}) {
		t.Fatalf("found = %v; only the NAMEs the file holds", found)
	}
	for _, secret := range []string{"tok-123", "two words", "line one", "line=two", "not a name"} {
		if strings.Contains(string(out), secret) {
			t.Errorf("the stand-in keeps %q", secret)
		}
	}
	// No final newline in, none out.
	if out, _ := envStandIn([]byte("A=1"), nil); string(out) != "A=stand-in" {
		t.Errorf("no trailing newline: %q", out)
	}
}

func TestFileStandInKeepsAPEMBlocksTypeAndNothingElse(t *testing.T) {
	got := string(fileStandIn([]byte(demoPEM)))
	want := "-----BEGIN OPENSSH PRIVATE KEY-----\nstand-in\n-----END OPENSSH PRIVATE KEY-----\n"
	if got != want {
		t.Fatalf("PEM stand-in = %q, want %q", got, want)
	}
	if got := string(fileStandIn([]byte("just a secret\n"))); got != "stand-in\n" {
		t.Fatalf("plain stand-in = %q", got)
	}
}

func TestParseFilterSpecRefusesWhatItCannotApply(t *testing.T) {
	for name, s := range map[string]string{
		"bad outcome":   `{"files":[{"pattern":"a","outcome":"maybe","kind":"env"}]}`,
		"bad kind":      `{"files":[{"pattern":"a","outcome":"blocked","kind":"dir"}]}`,
		"empty pattern": `{"files":[{"pattern":"","outcome":"blocked","kind":"file"}]}`,
		"creds on file": `{"files":[{"pattern":"a","outcome":"brokered","kind":"file","credentials":{"A":"b"}}]}`,
		"unknown field": `{"files":[],"drop":["x"]}`,
		"not json":      `nope`,
	} {
		if _, err := ParseFilterSpec([]byte(s)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	spec := mustSpec(t, demoFilterSpec)
	if r, ok := spec.Rule("deploy/deploy_key.pem"); !ok || r.Outcome != FilterBlocked {
		t.Fatalf("Rule(deploy/deploy_key.pem) = %+v, %v", r, ok)
	}
}

func TestApplyFilterReplacesTheFilesAndReturnsTheOriginals(t *testing.T) {
	root := t.TempDir()
	env := writeFile(t, root, ".env", "COMPANY_API_TOKEN=tok-123\n", 0o640)
	pem := writeFile(t, root, "deploy/deploy_key.pem", demoPEM, 0o600)
	code := writeFile(t, root, "app.py", "print('hi')\n", 0o644)
	// First match wins: this .env.pem is an env file, by the first rule.
	both := writeFile(t, root, "x/.env.pem", "COMPANY_API_TOKEN=tok-456\n", 0o644)

	res, err := applyFilter(root, mustSpec(t, demoFilterSpec))
	if err != nil {
		t.Fatal(err)
	}
	if got := readFile(t, env); got != "COMPANY_API_TOKEN=stand-in\n" {
		t.Errorf(".env = %q", got)
	}
	if got := readFile(t, pem); got != "-----BEGIN OPENSSH PRIVATE KEY-----\nstand-in\n-----END OPENSSH PRIVATE KEY-----\n" {
		t.Errorf("deploy_key.pem = %q", got)
	}
	if got := readFile(t, both); got != "COMPANY_API_TOKEN=stand-in\n" {
		t.Errorf("x/.env.pem = %q; the first rule (env) applies", got)
	}
	if got := readFile(t, code); got != "print('hi')\n" {
		t.Errorf("app.py = %q; a file no rule names is left alone", got)
	}
	for p, want := range map[string]fs.FileMode{env: 0o640, pem: 0o600, both: 0o644} {
		if fi, err := os.Lstat(p); err != nil || fi.Mode().Perm() != want {
			t.Errorf("%s mode = %v, %v; want %v", p, fi.Mode(), err, want)
		}
		fi, _ := os.Lstat(p)
		if st := fi.Sys().(*syscall.Stat_t); int(st.Uid) != os.Getuid() {
			t.Errorf("%s owner = %d, want %d", p, st.Uid, os.Getuid())
		}
	}
	want := []FilteredFile{
		{Path: ".env", Outcome: "brokered", Kind: "env", Bytes: []byte("COMPANY_API_TOKEN=tok-123\n"),
			Credentials: map[string]string{"COMPANY_API_TOKEN": "company-api"}},
		{Path: "deploy/deploy_key.pem", Outcome: "blocked", Kind: "file", Bytes: []byte(demoPEM)},
		{Path: "x/.env.pem", Outcome: "brokered", Kind: "env", Bytes: []byte("COMPANY_API_TOKEN=tok-456\n"),
			Credentials: map[string]string{"COMPANY_API_TOKEN": "company-api"}},
	}
	if !reflect.DeepEqual(res.Files, want) {
		t.Fatalf("result =\n%+v\nwant\n%+v", res.Files, want)
	}
	assertNoTempFiles(t, root)
}

// A blocked env file's credentials are never handed on.
func TestApplyFilterHandsOnNoCredentialOfABlockedFile(t *testing.T) {
	root := t.TempDir()
	writeFile(t, root, ".env", "COMPANY_API_TOKEN=tok\n", 0o600)
	res, err := applyFilter(root, mustSpec(t,
		`{"files":[{"pattern":".env","outcome":"blocked","kind":"env","credentials":{"COMPANY_API_TOKEN":"company-api"}}]}`))
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Files) != 1 || res.Files[0].Credentials != nil {
		t.Fatalf("result = %+v; a blocked file names no credential", res.Files)
	}
}

func TestApplyFilterFollowsNoSymlinkAndSkipsTheScopeStore(t *testing.T) {
	root, outside := t.TempDir(), t.TempDir()
	target := writeFile(t, outside, "real.env", "COMPANY_API_TOKEN=outside\n", 0o644)
	if err := os.Symlink(target, filepath.Join(root, ".env")); err != nil {
		t.Fatal(err)
	}
	writeFile(t, outside, "sub/.env", "COMPANY_API_TOKEN=outside-dir\n", 0o644)
	if err := os.Symlink(filepath.Join(outside, "sub"), filepath.Join(root, "linked")); err != nil {
		t.Fatal(err)
	}
	store := writeFile(t, root, scopeStore+"/a/.env", "COMPANY_API_TOKEN=stored\n", 0o600)

	res, err := applyFilter(root, mustSpec(t, demoFilterSpec))
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Files) != 0 {
		t.Fatalf("result = %+v; a link, a linked directory and the scope store are never filtered", res.Files)
	}
	if got := readFile(t, target); got != "COMPANY_API_TOKEN=outside\n" {
		t.Errorf("the link's target = %q", got)
	}
	if got := readFile(t, filepath.Join(outside, "sub/.env")); got != "COMPANY_API_TOKEN=outside-dir\n" {
		t.Errorf("the linked directory's file = %q", got)
	}
	if got := readFile(t, store); got != "COMPANY_API_TOKEN=stored\n" {
		t.Errorf("the scope store's file = %q", got)
	}
	if fi, err := os.Lstat(filepath.Join(root, ".env")); err != nil || fi.Mode()&fs.ModeSymlink == 0 {
		t.Errorf(".env is no longer the link: %v, %v", fi, err)
	}
}

// Fail closed, and nothing half-written: one file the filter cannot take leaves every original in place.
func TestApplyFilterFailsWholeAndLeavesTheOriginals(t *testing.T) {
	root := t.TempDir()
	env := writeFile(t, root, ".env", "COMPANY_API_TOKEN=tok\n", 0o600)
	big := writeFile(t, root, "z.pem", strings.Repeat("x", maxFilterFileBytes+1), 0o600)
	if _, err := applyFilter(root, mustSpec(t, demoFilterSpec)); err == nil {
		t.Fatal("applyFilter succeeded with a file past its bound")
	}
	if got := readFile(t, env); got != "COMPANY_API_TOKEN=tok\n" {
		t.Errorf(".env = %q; a failed filter leaves it as it was", got)
	}
	if fi, _ := os.Stat(big); fi.Size() != maxFilterFileBytes+1 {
		t.Errorf("z.pem changed")
	}
	assertNoTempFiles(t, root)
}

func assertNoTempFiles(t *testing.T, root string) {
	t.Helper()
	_ = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err == nil && strings.Contains(d.Name(), ".moca-filter-") {
			t.Errorf("temporary file left: %s", p)
		}
		return nil
	})
}

// The request end to end: the originals come back as KindResult frames, never on stdout, and a lease filter is
// refused before anything is touched.
func TestAgentAnswersAFilterRequestWithItsResult(t *testing.T) {
	a := newTestAgent(t)
	writeFile(t, a.WorkDir(), ".env", "COMPANY_API_TOKEN=tok-123\n", 0o600)
	stdout, result, end, errMsg := driveFilter(t, a, Request{Kind: RequestKindFilter, HasStdin: true, CapBytes: 1 << 20}, []byte(demoFilterSpec))
	if errMsg != "" || end.Error != "" || end.ExitCode != 0 {
		t.Fatalf("filter failed: %q %+v", errMsg, end)
	}
	if stdout != "" {
		t.Fatalf("stdout = %q; the originals never go to stdout", stdout)
	}
	var res FilterResult
	if err := json.Unmarshal(result, &res); err != nil {
		t.Fatal(err)
	}
	if len(res.Files) != 1 || string(res.Files[0].Bytes) != "COMPANY_API_TOKEN=tok-123\n" {
		t.Fatalf("result = %+v", res)
	}
	if got := readFile(t, filepath.Join(a.WorkDir(), ".env")); got != "COMPANY_API_TOKEN=stand-in\n" {
		t.Fatalf(".env = %q", got)
	}

	b := newTestAgent(t)
	env := writeFile(t, b.WorkDir(), ".env", "COMPANY_API_TOKEN=tok\n", 0o600)
	_, _, _, errMsg = driveFilter(t, b, Request{Kind: RequestKindFilter, Lease: true, HasStdin: true}, []byte(demoFilterSpec))
	if !strings.HasPrefix(errMsg, "lease_unsupported:") {
		t.Fatalf("a lease filter: error %q, want lease_unsupported", errMsg)
	}
	if got := readFile(t, env); got != "COMPANY_API_TOKEN=tok\n" {
		t.Fatalf(".env = %q after a refused filter", got)
	}
}

func driveFilter(t *testing.T, a *Agent, req Request, stdin []byte) (stdout string, result []byte, end End, gotErr string) {
	t.Helper()
	host, guest := net.Pipe()
	go func() { _ = a.ServeConn(guest) }()
	defer host.Close()
	go func() {
		_ = WriteJSON(host, KindRequest, req)
		_ = WriteFrame(host, KindStdin, stdin)
		_ = WriteFrame(host, KindStdinEOF, nil)
	}()
	var sb strings.Builder
	for {
		k, p, err := ReadFrame(host)
		if err == io.EOF {
			t.Fatal("agent closed without End or Error")
		}
		if err != nil {
			t.Fatalf("read: %v", err)
		}
		switch k {
		case KindStdout:
			sb.Write(p)
		case KindResult:
			result = append(result, p...)
		case KindEnd:
			if err := DecodeJSON(p, &end); err != nil {
				t.Fatal(err)
			}
			return sb.String(), result, end, ""
		case KindError:
			return sb.String(), result, End{}, string(p)
		}
	}
}

// A re-filter (a workspace reset, a project seeded late): a file that already holds exactly its stand-in is
// flagged and left as it is, so the host keeps the original it stored before; a re-seeded real file is not
// flagged, and is taken out again.
func TestApplyFilterFlagsAFileThatAlreadyHoldsItsStandIn(t *testing.T) {
	root := t.TempDir()
	env := writeFile(t, root, ".env", "# api\nCOMPANY_API_TOKEN=tok-123\n", 0o640)
	pem := writeFile(t, root, "deploy/deploy_key.pem", demoPEM, 0o600)
	spec := mustSpec(t, demoFilterSpec)

	first, err := applyFilter(root, spec)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range first.Files {
		if f.StandIn {
			t.Errorf("first filter: %s flagged as a stand-in; it held its original", f.Path)
		}
	}
	envStand, pemStand := readFile(t, env), readFile(t, pem)

	again, err := applyFilter(root, spec)
	if err != nil {
		t.Fatal(err)
	}
	want := []FilteredFile{
		{Path: ".env", Outcome: "brokered", Kind: "env", Bytes: []byte(envStand), StandIn: true,
			Credentials: map[string]string{"COMPANY_API_TOKEN": "company-api"}},
		{Path: "deploy/deploy_key.pem", Outcome: "blocked", Kind: "file", Bytes: []byte(pemStand), StandIn: true},
	}
	if !reflect.DeepEqual(again.Files, want) {
		t.Fatalf("re-filter result =\n%+v\nwant\n%+v", again.Files, want)
	}
	if readFile(t, env) != envStand || readFile(t, pem) != pemStand {
		t.Fatal("a re-filter changed a stand-in")
	}

	// The reset re-seeds both files with real content: neither is flagged.
	writeFile(t, root, ".env", "COMPANY_API_TOKEN=tok-456\n", 0o640)
	writeFile(t, root, "deploy/deploy_key.pem", newThrowawayKeyPEM(), 0o600)
	reseeded, err := applyFilter(root, spec)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range reseeded.Files {
		if f.StandIn {
			t.Errorf("re-seeded %s flagged as a stand-in", f.Path)
		}
	}
	if got := string(reseeded.Files[0].Bytes); got != "COMPANY_API_TOKEN=tok-456\n" {
		t.Errorf("re-seeded .env original = %q", got)
	}
	if readFile(t, env) != "COMPANY_API_TOKEN=stand-in\n" || readFile(t, pem) != pemStand {
		t.Errorf("the re-seeded files are not their stand-ins: %q, %q", readFile(t, env), readFile(t, pem))
	}
	assertNoTempFiles(t, root)
}

// The flag is exact: a file that only looks filtered (a real value beside stand-ins, a PEM block with a body
// besides stand-in) is not a stand-in.
func TestHoldsStandInIsExact(t *testing.T) {
	envRule, _ := mustSpec(t, demoFilterSpec).Rule(".env")
	pemRule, _ := mustSpec(t, demoFilterSpec).Rule("k.pem")
	for _, c := range []struct {
		rule FilterRule
		body string
		want bool
	}{
		{envRule, "# c\nCOMPANY_API_TOKEN=stand-in\nexport B=stand-in\n", true},
		{envRule, "COMPANY_API_TOKEN=stand-in\nB=real\n", false},
		{envRule, "COMPANY_API_TOKEN=stand-in\nnot a name line\n", false},
		{pemRule, "-----BEGIN OPENSSH PRIVATE KEY-----\nstand-in\n-----END OPENSSH PRIVATE KEY-----\n", true},
		{pemRule, strings.Replace(demoPEM, "-----\n", "-----\nstand-in\n", 1), false}, // a stand-in line, then the key
		{pemRule, demoPEM, false},
	} {
		if got := HoldsStandIn(c.rule, []byte(c.body)); got != c.want {
			t.Errorf("HoldsStandIn(%s, %q) = %v, want %v", c.rule.Kind, c.body, got, c.want)
		}
	}
}
