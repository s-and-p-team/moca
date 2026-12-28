package vmpool

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	ga "github.com/rossoctl/moca/remote-worker/internal/guestagent"
)

// The workspace's policy filter on the host (Sentry on Moca, aiac-intent #280, contract C3). A filter Exec runs in
// the run's VM as root: the guest puts each file the spec names by its stand-in and answers the originals. The pool
// keeps them in the run's store, FilteredRoot/<workspace_key>/, outside WorkspaceRoot, so no later VM of the run
// mounts them, and removes the store with the run's workspace (detachRunDirs):
//
//	<FilteredRoot>/<workspace_key>/   0700
//	  manifest.json                    0600
//	  files/<relpath>                  0600, the original bytes
//
// The worker runs as root, so the store is root's. Moca's egress (#281) reads it to lend a brokered credential.

// DefaultFilteredRoot is FilteredRoot when SH_FILTERED_ROOT names none.
const DefaultFilteredRoot = "/srv/filtered"

// maxFilterResultBytes bounds a filter's result as the host reads it from the guest (the guest's own bound on
// what it reads is 4 MiB, base64 in the JSON).
const maxFilterResultBytes = 8 << 20

// filteredWritingPrefix names a store being written. As with tombstonePrefix, no key starts with a dot, so a
// half-written store is never a key's store; the startup sweep removes any left behind.
const filteredWritingPrefix = ".writing-"

// filterManifest is manifest.json, field for field as contract C3 spells it.
type filterManifest struct {
	Files       []filterManifestFile                `json:"files"`
	Credentials map[string]filterManifestCredential `json:"credentials"`
}

type filterManifestFile struct {
	Path    string `json:"path"`
	Outcome string `json:"outcome"`
	Kind    string `json:"kind"`
}

type filterManifestCredential struct {
	File   string `json:"file"`
	Key    string `json:"key"`
	Host   string `json:"host"`
	Header string `json:"header"`
	Scheme string `json:"scheme"`
}

// filteredDir resolves FilteredRoot/<key>, with workspaceDir's containment check.
func (p *pool) filteredDir(key string) (string, error) {
	root := filepath.Clean(p.cfg.FilteredRoot)
	dir := filepath.Clean(filepath.Join(root, key))
	if filepath.Dir(dir) != root || dir == root {
		return "", refusal(RefuseInvalidKey, "workspace_key %q does not resolve directly inside %s", key, root)
	}
	return dir, nil
}

// beginFilter is a filter Exec's start, before anything is acquired: the spec is read, the key's filter lock is
// taken (so two filter Execs of one run never both read the workspace), and a run whose store already exists is
// done: its workspace was filtered, the store goes with the workspace, and filtering it again would read the
// stand-ins and lose the originals. unlock is non-nil whenever err is nil.
func (p *pool) beginFilter(key string, e Exec) (spec ga.FilterSpec, unlock func(), done bool, err error) {
	if e.Mode != ModePerExec {
		return spec, nil, false, p.refuse(RefuseFilter, "filter for %q: a filter is per-exec, not %s", key, e.Mode)
	}
	if spec, err = ga.ParseFilterSpec(e.Stdin); err != nil {
		return spec, nil, false, p.refuse(RefuseFilter, "filter for %q: %v", key, err)
	}
	dir, err := p.filteredDir(key)
	if err != nil {
		return spec, nil, false, p.countRefusal(err)
	}
	unlock = p.filterLocks.lock(key)
	if _, err := os.Lstat(dir); err == nil {
		log.Printf("vmpool: filter for %q: the workspace is filtered already (%s); nothing to do", key, dir)
		return spec, unlock, true, nil
	} else if !os.IsNotExist(err) {
		unlock()
		return spec, nil, false, p.refuse(RefuseFilter, "filter for %q: %v", key, err)
	}
	return spec, unlock, false, nil
}

// storeFiltered checks a filter's result against its spec and writes the run's store. Any failure fails the Exec.
func (p *pool) storeFiltered(key string, spec ga.FilterSpec, res Result) error {
	if res.ExitCode != 0 {
		return p.refuse(RefuseFilter, "filter for %q: the guest ended with %d", key, res.ExitCode)
	}
	if res.Filtered == nil {
		return p.refuse(RefuseFilter, "filter for %q: the guest sent no result (an agent without the filter?)", key)
	}
	m, files, err := filterStore(spec, res.Filtered)
	if err != nil {
		return p.refuse(RefuseFilter, "filter for %q: %v", key, err)
	}
	dir, err := p.filteredDir(key)
	if err != nil {
		return p.countRefusal(err)
	}
	if err := writeFilterStore(dir, m, files); err != nil {
		return p.refuse(RefuseFilter, "filter for %q: write the store: %v", key, err)
	}
	log.Printf("vmpool: filter for %q: %d file(s) taken out, %d credential(s) to broker; store %s",
		key, len(m.Files), len(m.Credentials), dir)
	return nil
}

// filterStore is the store a guest's result makes, checked against the spec the host sent: the guest is not
// trusted, so each path must be a clean workspace-relative path, named once, and taken by the rule the spec
// itself gives it; an env file's NAMEs must be its rule's. The credentials are the spec's uses of the brokered
// files' NAMEs, the first file (by path) naming one winning; a credential a blocked file's rule names is never
// listed, so nothing can lend it.
func filterStore(spec ga.FilterSpec, raw []byte) (filterManifest, []ga.FilteredFile, error) {
	var r ga.FilterResult
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&r); err != nil {
		return filterManifest{}, nil, fmt.Errorf("undecodable result: %w", err)
	}
	sort.Slice(r.Files, func(i, j int) bool { return r.Files[i].Path < r.Files[j].Path })
	m := filterManifest{Files: []filterManifestFile{}, Credentials: map[string]filterManifestCredential{}}
	seen := map[string]bool{}
	blockedCreds := map[string]bool{}
	for _, f := range r.Files {
		if !cleanRel(f.Path) || seen[f.Path] {
			return filterManifest{}, nil, fmt.Errorf("result path %q is not a clean, unique workspace path", clipForLog(f.Path))
		}
		seen[f.Path] = true
		rule, ok := spec.Rule(f.Path)
		if !ok || rule.Outcome != f.Outcome || rule.Kind != f.Kind {
			return filterManifest{}, nil, fmt.Errorf("result path %q is not taken by the spec as %s/%s", clipForLog(f.Path), clipForLog(f.Outcome), clipForLog(f.Kind))
		}
		for name, cred := range f.Credentials {
			if rule.Credentials[name] != cred {
				return filterManifest{}, nil, fmt.Errorf("result path %q: NAME %q is not its rule's", clipForLog(f.Path), clipForLog(name))
			}
		}
		if f.Outcome == ga.FilterBlocked {
			for _, cred := range rule.Credentials {
				blockedCreds[cred] = true
			}
		}
		m.Files = append(m.Files, filterManifestFile{Path: f.Path, Outcome: f.Outcome, Kind: f.Kind})
	}
	for _, f := range r.Files {
		if f.Outcome != ga.FilterBrokered {
			continue
		}
		names := make([]string, 0, len(f.Credentials))
		for name := range f.Credentials {
			names = append(names, name)
		}
		sort.Strings(names)
		for _, name := range names {
			cred := f.Credentials[name]
			use, ok := spec.Credentials[cred]
			if _, taken := m.Credentials[cred]; !ok || taken || blockedCreds[cred] {
				continue
			}
			m.Credentials[cred] = filterManifestCredential{File: f.Path, Key: name, Host: use.Host, Header: use.Header, Scheme: use.Scheme}
		}
	}
	return m, r.Files, nil
}

// cleanRel reports whether rel is a clean, slash-separated path inside the workspace: no leading slash, no `..`,
// no `.` segment, no empty segment, no backslash.
func cleanRel(rel string) bool {
	return rel != "" && rel != "." && !strings.Contains(rel, `\`) && path.Clean(rel) == rel &&
		filepath.IsLocal(filepath.FromSlash(rel))
}

// writeFilterStore writes the store into a hidden directory beside dir, every file fsynced, and renames it into
// place: a reader (egress, #281) finds a whole store or none. A failure removes what it wrote.
func writeFilterStore(dir string, m filterManifest, files []ga.FilteredFile) (err error) {
	root := filepath.Dir(dir)
	if err := os.MkdirAll(root, 0o700); err != nil {
		return err
	}
	tmp, err := os.MkdirTemp(root, filteredWritingPrefix+filepath.Base(dir)+"-")
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			_ = os.RemoveAll(tmp)
		}
	}()
	if err := os.Chmod(tmp, 0o700); err != nil {
		return err
	}
	if err := os.Mkdir(filepath.Join(tmp, "files"), 0o700); err != nil {
		return err
	}
	for _, f := range files {
		dst := filepath.Join(tmp, "files", filepath.FromSlash(f.Path))
		if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
			return err
		}
		if err := writeSynced(dst, f.Bytes); err != nil {
			return err
		}
	}
	b, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	if err := writeSynced(filepath.Join(tmp, "manifest.json"), append(b, '\n')); err != nil {
		return err
	}
	if err := os.Rename(tmp, dir); err != nil {
		return err
	}
	return syncPath(root)
}

// writeSynced creates path (it must not exist) at 0600 with b, and fsyncs it.
func writeSynced(p string, b []byte) error {
	f, err := os.OpenFile(p, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	_, err = f.Write(b)
	if err == nil {
		err = f.Chmod(0o600)
	}
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	return err
}

func syncPath(p string) error {
	d, err := os.Open(p)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

// detachFiltered renames key's store, if any, out of the key's name space, as detachWorkspace does a workspace,
// and returns the new path ("" when there was none).
func detachFiltered(root, key string) (string, error) {
	root = filepath.Clean(root)
	dir := filepath.Join(root, key)
	if filepath.Dir(dir) != root {
		return "", fmt.Errorf("filtered store %q is not directly inside %s", key, root)
	}
	tomb := filepath.Join(root, fmt.Sprintf("%s%s-%d-%d", tombstonePrefix, key, time.Now().UnixNano(), tombstoneSeq.Add(1)))
	switch err := os.Rename(dir, tomb); {
	case err == nil:
		return tomb, nil
	case os.IsNotExist(err):
		return "", nil
	default:
		return "", err
	}
}

// detachRunDirs detaches the run's workspace and then its filtered store, returning the paths to remove. Every
// path that removes a run's workspace goes through here, so the originals never outlive the workspace they were
// taken from. A workspace that cannot be detached is an error, and its store is kept with it. A store that cannot
// be detached once its workspace has gone is logged and left; the next worker's startup sweep cannot match it to
// a workspace either, so it stays until an operator removes it, and it is root's alone.
func (p *pool) detachRunDirs(key, dir string) ([]string, error) {
	tomb, err := detachWorkspace(dir)
	if err != nil {
		return nil, err
	}
	var tombs []string
	if tomb != "" {
		tombs = append(tombs, tomb)
	}
	ftomb, ferr := detachFiltered(p.cfg.FilteredRoot, key)
	if ferr != nil {
		log.Printf("vmpool: detach the filtered store of %q: %v; kept", key, ferr)
	} else if ftomb != "" {
		tombs = append(tombs, ftomb)
	}
	return tombs, nil
}

// filteredLeftovers is what a previous worker left under FilteredRoot: tombstones it never finished removing and
// stores it never finished writing. The startup sweep removes both.
func (p *pool) filteredLeftovers() []string {
	root := filepath.Clean(p.cfg.FilteredRoot)
	ents, err := os.ReadDir(root)
	if err != nil {
		if !os.IsNotExist(err) {
			log.Printf("vmpool: startup sweep: read %s: %v", root, err)
		}
		return nil
	}
	var out []string
	for _, e := range ents {
		if n := e.Name(); strings.HasPrefix(n, tombstonePrefix) || strings.HasPrefix(n, filteredWritingPrefix) {
			out = append(out, filepath.Join(root, n))
		}
	}
	return out
}

// keyedMutex is one mutex per key, kept only while held or waited for.
type keyedMutex struct {
	mu sync.Mutex
	m  map[string]*keyedEntry
}

type keyedEntry struct {
	mu sync.Mutex
	n  int
}

// lock takes key's mutex and returns its unlock.
func (k *keyedMutex) lock(key string) func() {
	k.mu.Lock()
	if k.m == nil {
		k.m = map[string]*keyedEntry{}
	}
	e := k.m[key]
	if e == nil {
		e = &keyedEntry{}
		k.m[key] = e
	}
	e.n++
	k.mu.Unlock()
	e.mu.Lock()
	return func() {
		e.mu.Unlock()
		k.mu.Lock()
		if e.n--; e.n == 0 {
			delete(k.m, key)
		}
		k.mu.Unlock()
	}
}
