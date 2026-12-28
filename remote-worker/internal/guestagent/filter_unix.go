//go:build unix

package guestagent

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"syscall"
)

// filterTarget is one file the walk matched, with what applyFilter needs to replace it.
type filterTarget struct {
	rel, abs string
	rule     FilterRule
	orig     []byte
	standIn  []byte
	creds    map[string]string
	already  bool // the file held exactly its stand-in: an earlier filter took it out, and it is left as it is
	uid, gid int
	perm     fs.FileMode
	tmp      string
}

// applyFilter puts each file under root that a rule of spec matches by its stand-in, and returns the originals.
//
// The walk does not follow symlinks (a link is skipped, and a linked directory is not entered), skips everything
// that is not a regular file, and never enters the scope's store. Then, for every match, the original is read
// (O_NOFOLLOW, and checked to be the regular file the walk saw), and its stand-in is written to a temporary file
// in the same directory, with the original's owner and mode, and fsynced. Only once every stand-in is on disk is
// each renamed over its original, and each directory fsynced. So a failure before the renames (a read, a write, a
// file too large) leaves every original in place and removes every temporary file: the request fails and nothing
// is half-written. A rename failing part-way (the same directory, so only an I/O error) fails the request too.
//
// A file that already holds exactly its stand-in (an earlier filter took it out) is left untouched and reported
// with StandIn set, so the host keeps the original it stored then rather than the stand-in's bytes.
func applyFilter(root string, spec FilterSpec) (FilterResult, error) {
	res := FilterResult{Files: []FilteredFile{}}
	if len(spec.Files) == 0 {
		return res, nil
	}
	var targets []*filterTarget
	err := filepath.WalkDir(root, func(abs string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, rerr := filepath.Rel(root, abs)
		if rerr != nil {
			return rerr
		}
		if rel == "." {
			return nil
		}
		rel = filepath.ToSlash(rel)
		if d.IsDir() {
			if rel == scopeStore {
				return fs.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() {
			return nil // a symlink, a socket, a device: never followed, never filtered
		}
		if r, ok := spec.Rule(rel); ok {
			targets = append(targets, &filterTarget{rel: rel, abs: abs, rule: r})
		}
		return nil
	})
	if err != nil {
		return FilterResult{}, fmt.Errorf("filter: walk the workspace: %w", err)
	}

	cleanup := func() {
		for _, t := range targets {
			if t.tmp != "" {
				_ = os.Remove(t.tmp)
			}
		}
	}
	total := 0
	for _, t := range targets {
		if err := readTarget(t); err != nil {
			cleanup()
			return FilterResult{}, fmt.Errorf("filter: %s: %w", t.rel, err)
		}
		if total += len(t.orig); total > maxFilterTotalBytes {
			cleanup()
			return FilterResult{}, fmt.Errorf("filter: the files to take out exceed %d bytes", maxFilterTotalBytes)
		}
		t.standIn, t.creds = StandInFor(t.rule, t.orig)
		if t.already = bytes.Equal(t.standIn, t.orig); t.already {
			continue // filtered before: nothing to write, and its bytes are no original
		}
		if err := writeStandIn(t); err != nil {
			cleanup()
			return FilterResult{}, fmt.Errorf("filter: %s: write the stand-in: %w", t.rel, err)
		}
	}
	dirs := map[string]bool{}
	for _, t := range targets {
		if t.already {
			continue
		}
		if err := os.Rename(t.tmp, t.abs); err != nil {
			cleanup()
			return FilterResult{}, fmt.Errorf("filter: %s: put the stand-in in place: %w", t.rel, err)
		}
		t.tmp = ""
		dirs[filepath.Dir(t.abs)] = true
	}
	for dir := range dirs {
		if err := syncDir(dir); err != nil {
			return FilterResult{}, fmt.Errorf("filter: sync %s: %w", dir, err)
		}
	}
	sort.Slice(targets, func(i, j int) bool { return targets[i].rel < targets[j].rel })
	for _, t := range targets {
		f := FilteredFile{Path: t.rel, Outcome: t.rule.Outcome, Kind: t.rule.Kind, Bytes: t.orig, StandIn: t.already}
		if t.rule.Outcome == FilterBrokered {
			f.Credentials = t.creds // a blocked file's credentials are never handed on
		}
		res.Files = append(res.Files, f)
	}
	return res, nil
}

// readTarget reads t's original, refusing a path that is no longer the regular file the walk saw, and records its
// owner and mode.
func readTarget(t *filterTarget) error {
	f, err := os.OpenFile(t.abs, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return err
	}
	if !fi.Mode().IsRegular() {
		return errors.New("not a regular file")
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return errors.New("no owner to keep")
	}
	if fi.Size() > maxFilterFileBytes {
		return fmt.Errorf("larger than %d bytes", maxFilterFileBytes)
	}
	b, err := io.ReadAll(io.LimitReader(f, maxFilterFileBytes+1))
	if err != nil {
		return err
	}
	if len(b) > maxFilterFileBytes {
		return fmt.Errorf("larger than %d bytes", maxFilterFileBytes)
	}
	t.orig, t.uid, t.gid = b, int(st.Uid), int(st.Gid)
	t.perm = fi.Mode() & (fs.ModePerm | fs.ModeSetuid | fs.ModeSetgid | fs.ModeSticky)
	return nil
}

// writeStandIn writes t's stand-in to a new temporary file beside the original, owned and moded as the original,
// and fsyncs it. t.tmp names it once it exists, so a failure after that removes it.
func writeStandIn(t *filterTarget) error {
	var nonce [8]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return err
	}
	tmp := filepath.Join(filepath.Dir(t.abs), "."+filepath.Base(t.abs)+".moca-filter-"+hex.EncodeToString(nonce[:]))
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return err
	}
	t.tmp = tmp
	err = func() error {
		if err := f.Chown(t.uid, t.gid); err != nil {
			return err
		}
		// After the chown, which clears the set-id bits.
		if err := f.Chmod(t.perm); err != nil {
			return err
		}
		if _, err := f.Write(t.standIn); err != nil {
			return err
		}
		return f.Sync()
	}()
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	return err
}

func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}
