//go:build linux

package guestagent

import (
	"errors"
	"fmt"
	"os"

	"golang.org/x/sys/unix"
)

// dropPaths removes, as root, every workspace path that a pattern of the call's drop matches (drop.go), and syncs
// what it removed to the workspace's disk, so a VM that dies next does not bring it back. Nothing to drop: nothing
// is read.
func (a *Agent) dropPaths(patterns []string) error {
	if len(patterns) == 0 {
		return nil
	}
	if err := checkDrop(patterns); err != nil {
		return err
	}
	n, err := dropMatching(a.opts.WorkDir, patterns)
	if n > 0 {
		unix.Sync()
	}
	return err
}

// dropMatching removes each path under root that matches a pattern, and returns how many it removed (a folder
// counts once). The walk opens each folder beneath its parent, following no symlink and no magic link, so a
// symlink in the workspace is matched (and removed) as itself and never leads the walk or a removal outside. It
// goes into a folder only when a pattern can match something in it, and never into the #248 store. The first
// path it cannot remove stops it with an error: the request then fails before its command runs.
func dropMatching(root string, patterns []string) (int, error) {
	rootFD, err := unix.Open(root, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return 0, fmt.Errorf("open the workspace: %w", err)
	}
	defer unix.Close(rootFD)
	return dropIn(rootFD, "", patterns)
}

func dropIn(dirFD int, rel string, patterns []string) (int, error) {
	names, err := dirNames(dirFD)
	if err != nil {
		return 0, fmt.Errorf("list %s: %w", relOrRoot(rel), err)
	}
	n := 0
	for _, name := range names {
		r := name
		if rel != "" {
			r = rel + "/" + name
		}
		if r == scopeStore {
			continue
		}
		var st unix.Stat_t
		if err := unix.Fstatat(dirFD, name, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
			if errors.Is(err, unix.ENOENT) {
				continue
			}
			return n, fmt.Errorf("stat %s: %w", r, err)
		}
		if scopeHides(patterns, r) {
			if err := removeBeneath(dirFD, name, &st); err != nil {
				return n, fmt.Errorf("remove %s: %w", r, err)
			}
			n++
			continue
		}
		if st.Mode&unix.S_IFMT != unix.S_IFDIR || !dropMayMatchBelow(patterns, r) {
			continue
		}
		fd, err := openDirBeneath(dirFD, name)
		if err != nil {
			return n, fmt.Errorf("open %s: %w", r, err)
		}
		k, err := dropIn(fd, r, patterns)
		unix.Close(fd)
		n += k
		if err != nil {
			return n, err
		}
	}
	return n, nil
}

// removeBeneath removes the entry name of the folder dirFD, lstat'ed as st: a folder with everything in it, any
// other entry (a symlink included) itself.
func removeBeneath(dirFD int, name string, st *unix.Stat_t) error {
	if st.Mode&unix.S_IFMT != unix.S_IFDIR {
		if err := unix.Unlinkat(dirFD, name, 0); err != nil && !errors.Is(err, unix.ENOENT) {
			return err
		}
		return nil
	}
	fd, err := openDirBeneath(dirFD, name)
	if err != nil {
		return err
	}
	names, err := dirNames(fd)
	if err == nil {
		for _, child := range names {
			var cst unix.Stat_t
			if err = unix.Fstatat(fd, child, &cst, unix.AT_SYMLINK_NOFOLLOW); err != nil {
				if errors.Is(err, unix.ENOENT) {
					err = nil
					continue
				}
				break
			}
			if err = removeBeneath(fd, child, &cst); err != nil {
				err = fmt.Errorf("%s: %w", child, err)
				break
			}
		}
	}
	unix.Close(fd)
	if err != nil {
		return err
	}
	if err := unix.Unlinkat(dirFD, name, unix.AT_REMOVEDIR); err != nil && !errors.Is(err, unix.ENOENT) {
		return err
	}
	return nil
}

// openDirBeneath opens the folder name of dirFD for listing, following no symlink: a symlink is ELOOP, never its
// target.
func openDirBeneath(dirFD int, name string) (int, error) {
	return unix.Openat2(dirFD, name, &unix.OpenHow{
		Flags:   unix.O_RDONLY | unix.O_DIRECTORY | unix.O_NOFOLLOW | unix.O_CLOEXEC,
		Resolve: resolveBeneath,
	})
}

// dirNames lists the folder dirFD's entries, leaving dirFD open.
func dirNames(dirFD int) ([]string, error) {
	dup, err := unix.Dup(dirFD)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(dup), "dir")
	defer f.Close()
	return f.Readdirnames(-1)
}

func relOrRoot(rel string) string {
	if rel == "" {
		return "the workspace"
	}
	return rel
}
