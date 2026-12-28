//go:build linux

package guestagent

import (
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

// As root (the guest's agent is), the stand-in keeps another user's ownership and the original's mode. The
// chown needs root, so this skips elsewhere, as the scope tests do.
func TestApplyFilterKeepsAnotherUsersOwnerAndMode(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("keeping another user's owner needs root: run as root")
	}
	root := t.TempDir()
	p := writeFile(t, root, "deploy/deploy_key.pem", demoPEM, 0o640)
	if err := os.Chown(p, 1234, 2345); err != nil {
		t.Fatal(err)
	}
	if _, err := applyFilter(root, mustSpec(t, demoFilterSpec)); err != nil {
		t.Fatal(err)
	}
	var st unix.Stat_t
	if err := unix.Lstat(filepath.Join(root, "deploy/deploy_key.pem"), &st); err != nil {
		t.Fatal(err)
	}
	if st.Uid != 1234 || st.Gid != 2345 || st.Mode&0o7777 != 0o640 {
		t.Fatalf("stand-in uid=%d gid=%d mode=%o; want 1234 2345 640", st.Uid, st.Gid, st.Mode&0o7777)
	}
}
