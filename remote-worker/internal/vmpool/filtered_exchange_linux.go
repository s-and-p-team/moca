//go:build linux

package vmpool

import "golang.org/x/sys/unix"

// exchangeDirs swaps the directories at a and b in one rename (RENAME_EXCHANGE): each name always names a whole
// directory. Both must exist on one file system.
func exchangeDirs(a, b string) error {
	return unix.Renameat2(unix.AT_FDCWD, a, unix.AT_FDCWD, b, unix.RENAME_EXCHANGE)
}
