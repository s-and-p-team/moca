//go:build darwin

package vmpool

import "golang.org/x/sys/unix"

// exchangeDirs swaps the directories at a and b in one rename (RENAME_SWAP), as Linux's RENAME_EXCHANGE does; only
// for tests on a Mac.
func exchangeDirs(a, b string) error {
	return unix.RenamexNp(a, b, unix.RENAME_SWAP)
}
