//go:build linux

package guestagent

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

// runScoped runs a per-exec command whose request names paths to hide (scope.go). The order is the safety:
//   - restore first: a VM that died in a scoped command left its hidden paths in the store;
//   - remount the workspace nodev,nosuid and hand it to the exec identity, as a lease does (leaseHarden,
//     normaliseWorkspace), so the command can still write the workspace as that identity;
//   - move each hidden path into the root-only store, recording it in the store's manifest before the move;
//   - run the command through the lease shim as the exec identity: it cannot open the store, undo a mount,
//     or become root again;
//   - restore.
//
// It fails closed: an image with no exec identity (no lease-v1), or any step before the command, refuses the
// command rather than run it with the paths in view.
func (a *Agent) runScoped(req Request, stdin []byte, w *frameWriter) (End, error) {
	lo := a.opts.Lease
	if lo.CgroupRoot == "" {
		return End{}, errors.New("guest-agent: scope: this guest has no exec identity (lease-v1), so it cannot hide a path from a command")
	}
	root := a.opts.WorkDir
	if err := restoreScope(root, lo.UID, lo.GID); err != nil {
		return End{}, fmt.Errorf("guest-agent: scope: restore: %w", err)
	}
	if err := remountNoDevNoSuid(root); err != nil {
		return End{}, fmt.Errorf("guest-agent: scope: remount workspace nodev,nosuid: %w", err)
	}
	if _, err := normaliseWorkspace(root, lo.UID, lo.GID); err != nil {
		return End{}, fmt.Errorf("guest-agent: scope: normalise workspace: %w", err)
	}
	t0 := time.Now()
	n, err := hideScope(root, req.Hide)
	if err != nil {
		if rerr := restoreScope(root, lo.UID, lo.GID); rerr != nil {
			log.Printf("guest-agent: scope: restore after a failed hide: %v", rerr)
		}
		return End{}, fmt.Errorf("guest-agent: scope: hide: %w", err)
	}
	log.Printf("guest-agent: scope: hid %d path(s) for this command in %s", n, time.Since(t0))
	end, runErr := a.runAsExecUser(req, stdin, w)
	if err := restoreScope(root, lo.UID, lo.GID); err != nil {
		log.Printf("guest-agent: scope: restore: %v", err)
		if runErr == nil {
			runErr = fmt.Errorf("guest-agent: scope: restore: %w", err)
		}
	}
	// The host's own sync is part of the command (launcher_firecracker.go's wrapCommand: `( cmd ); sync`), so it
	// ran before the restore. Without this one the restore's renames die with the VM, and the hidden paths stay in
	// the store until the next scoped command (found on the KVM host, #248).
	unix.Sync()
	return end, runErr
}

// restoreLeftScope restores the store a dead VM left, if any, before a per-exec command.
func (a *Agent) restoreLeftScope() error {
	var st unix.Stat_t
	if err := unix.Lstat(filepath.Join(a.opts.WorkDir, scopeStore), &st); err != nil {
		return nil // No store: the common case.
	}
	err := restoreScope(a.opts.WorkDir, a.opts.Lease.UID, a.opts.Lease.GID)
	unix.Sync()
	return err
}

// runAsExecUser is runFreshChild through the lease shim: the command runs as the exec identity, in the
// workspace, with the bounding set cleared, no_new_privs and the shim's seccomp filter.
func (a *Agent) runAsExecUser(req Request, stdin []byte, w *frameWriter) (End, error) {
	lo := a.opts.Lease
	shim := lo.ShimPath
	if shim == "" {
		shim = "/proc/self/exe"
	}
	cmd := exec.Command(shim, ShimArg, strconv.Itoa(lo.UID), strconv.Itoa(lo.GID), lo.Home, leaseExecUser,
		ShimCwdInherited, "--", a.opts.Shell, "-c", req.Command)
	cmd.Dir = a.opts.WorkDir
	cmd.Stdout = w.stdoutWriter()
	cmd.Stderr = w.stderrWriter()
	// A command with no stdin reads /dev/null (cmd.Stdin nil), as on the parked shell: a pipe would make a tool
	// that searches its stdin when it is one (`rg` with no path) search nothing (found on the KVM host, #248).
	var in io.WriteCloser
	if req.HasStdin {
		var err error
		if in, err = cmd.StdinPipe(); err != nil {
			return End{}, err
		}
	}
	if err := cmd.Start(); err != nil {
		return End{}, err
	}
	if in != nil {
		go func() {
			_, _ = in.Write(stdin)
			_ = in.Close()
		}()
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	var timeout <-chan time.Time
	if req.TimeoutS > 0 {
		tm := time.NewTimer(time.Duration(req.TimeoutS) * time.Second)
		defer tm.Stop()
		timeout = tm.C
	}
	select {
	case err := <-done:
		if ee, ok := err.(*exec.ExitError); ok {
			return End{ExitCode: int32(ee.ExitCode())}, nil
		}
		if err != nil {
			return End{}, err
		}
		return End{ExitCode: 0}, nil
	case <-timeout:
		_ = cmd.Process.Kill()
		<-done
		return End{}, fmt.Errorf("timeout:%d", req.TimeoutS)
	}
}

// resolveBeneath is how every path under the workspace is opened for a move: beneath root, following no
// symlink and no magic link, so a command that replaced a folder with a symlink cannot steer root's rename.
const resolveBeneath = unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS

// hideScope moves each workspace path that a pattern matches into the store, and returns how many. A matched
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

// restoreScope moves each path in the store back to its place, and removes the store once it is empty. It
// trusts a store only if it is a real directory, root's, mode 0700: one the exec identity made or replaced is
// refused. A path whose place a command has taken since stays in the store (never overwritten), for a later
// restore, and is logged.
func restoreScope(root string, uid, gid int) error {
	rootFD, err := unix.Open(root, unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer unix.Close(rootFD)
	var st unix.Stat_t
	if err := unix.Fstatat(rootFD, scopeStore, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		if errors.Is(err, unix.ENOENT) {
			return nil
		}
		return err
	}
	if st.Mode&unix.S_IFMT != unix.S_IFDIR || st.Uid != 0 || st.Mode&0o777 != 0o700 {
		return fmt.Errorf("%s is not the guest's own store (mode %o, uid %d), so it is not trusted", scopeStore, st.Mode, st.Uid)
	}
	store, err := openStore(rootFD)
	if err != nil {
		return err
	}
	defer unix.Close(store)
	entries, err := readManifest(store)
	if err != nil {
		return err
	}
	var left []scopeEntry
	for _, e := range entries {
		var est unix.Stat_t
		if err := unix.Fstatat(store, e.Name, &est, unix.AT_SYMLINK_NOFOLLOW); err != nil {
			continue // Recorded but never moved (a crash between the manifest and the move).
		}
		if err := restoreEntry(rootFD, store, e, uid, gid); err != nil {
			log.Printf("guest-agent: scope: %s stays hidden: %v", e.Rel, err)
			left = append(left, e)
		}
	}
	if len(left) > 0 {
		return writeManifest(store, left)
	}
	if err := unix.Unlinkat(store, scopeManifest, 0); err != nil && !errors.Is(err, unix.ENOENT) {
		return err
	}
	return unix.Unlinkat(rootFD, scopeStore, unix.AT_REMOVEDIR)
}

// restoreEntry moves one entry back, making its missing parent folders as the exec identity's.
func restoreEntry(rootFD, store int, e scopeEntry, uid, gid int) error {
	if dir := filepath.Dir(e.Rel); dir != "." {
		if err := mkdirBeneath(rootFD, dir, uid, gid); err != nil {
			return err
		}
	}
	parent, base, err := openParent(rootFD, e.Rel)
	if err != nil {
		return err
	}
	defer unix.Close(parent)
	var st unix.Stat_t
	if err := unix.Fstatat(parent, base, &st, unix.AT_SYMLINK_NOFOLLOW); err == nil {
		return errors.New("a command made a new entry at its place")
	}
	return unix.Renameat(store, e.Name, parent, base)
}

// openParent opens the folder of rel beneath root (no symlinks) and returns it with rel's last segment.
func openParent(rootFD int, rel string) (int, string, error) {
	dir, base := filepath.Split(rel)
	dir = strings.TrimSuffix(dir, "/")
	if dir == "" {
		dir = "."
	}
	fd, err := unix.Openat2(rootFD, dir, &unix.OpenHow{Flags: unix.O_PATH | unix.O_DIRECTORY | unix.O_CLOEXEC, Resolve: resolveBeneath})
	if err != nil {
		return -1, "", fmt.Errorf("open %s: %w", dir, err)
	}
	return fd, base, nil
}

// mkdirBeneath makes each missing folder of dir beneath root, owned by uid:gid, following no symlink.
func mkdirBeneath(rootFD int, dir string, uid, gid int) error {
	cur := ""
	for _, seg := range strings.Split(dir, "/") {
		parent := cur
		if parent == "" {
			parent = "."
		}
		cur = filepath.Join(cur, seg)
		fd, err := unix.Openat2(rootFD, parent, &unix.OpenHow{Flags: unix.O_PATH | unix.O_DIRECTORY | unix.O_CLOEXEC, Resolve: resolveBeneath})
		if err != nil {
			return err
		}
		err = unix.Mkdirat(fd, seg, 0o2775)
		if err == nil {
			err = unix.Fchownat(fd, seg, uid, gid, unix.AT_SYMLINK_NOFOLLOW)
		} else if errors.Is(err, unix.EEXIST) {
			err = nil
		}
		unix.Close(fd)
		if err != nil {
			return err
		}
	}
	return nil
}

func openStore(rootFD int) (int, error) {
	fd, err := unix.Openat2(rootFD, scopeStore, &unix.OpenHow{Flags: unix.O_RDONLY | unix.O_DIRECTORY | unix.O_CLOEXEC, Resolve: resolveBeneath})
	if err != nil {
		return -1, fmt.Errorf("open the store: %w", err)
	}
	return fd, nil
}

func writeManifest(store int, entries []scopeEntry) error {
	data, err := json.Marshal(entries)
	if err != nil {
		return err
	}
	fd, err := unix.Openat(store, scopeManifest+".new", unix.O_WRONLY|unix.O_CREAT|unix.O_TRUNC|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0o600)
	if err != nil {
		return err
	}
	_, werr := unix.Write(fd, data)
	if werr == nil {
		werr = unix.Fsync(fd)
	}
	unix.Close(fd)
	if werr != nil {
		return werr
	}
	return unix.Renameat(store, scopeManifest+".new", store, scopeManifest)
}

func readManifest(store int) ([]scopeEntry, error) {
	fd, err := unix.Openat(store, scopeManifest, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		if errors.Is(err, unix.ENOENT) {
			return nil, nil
		}
		return nil, err
	}
	f := os.NewFile(uintptr(fd), scopeManifest)
	defer f.Close()
	var entries []scopeEntry
	if err := json.NewDecoder(f).Decode(&entries); err != nil {
		return nil, fmt.Errorf("the store's manifest: %w", err)
	}
	return entries, nil
}
