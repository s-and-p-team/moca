//go:build linux

package guestagent

import (
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// The fixed cost of a scoped command, step by step (aiac-intent #277). Not a regular test: set
// MOCA_SCOPE_COST=1 and run as root, where overlayfs exists. Each variant starts `sh -c true` n times and
// reports its median; the differences between consecutive variants are each step's cost:
//
//	A  sh, started directly as root                       (a process start)
//	B  the shim, which drops to the exec identity, then sh (the second process and the drop)
//	C  B, in a new mount namespace                          (the namespace)
//	D  C, with a view of an empty plan                      (the view's fixed mounts: tmpfs, binds, overlay)
//	E  C, with the demo's plan: .env hidden, parser.py writable, README.md read-only (each path's mount)
func TestScopeCostBreakdown(t *testing.T) {
	if os.Getenv("MOCA_SCOPE_COST") == "" {
		t.Skip("set MOCA_SCOPE_COST=1 to measure (as root)")
	}
	root := viewWorkspace(t)
	const n = 40
	start := func(newNS bool, plan *viewPlan) time.Duration {
		var cmd *exec.Cmd
		if plan == nil && !newNS {
			cmd = exec.Command("/bin/sh", "-c", "true")
		} else {
			cmd = exec.Command(os.Args[0], ShimArg, testExecID, testExecID, t.TempDir(), "sbx", "-", "--", "/bin/sh", "-c", "true")
		}
		cmd.Dir = "/"
		if newNS {
			cmd.SysProcAttr = &syscall.SysProcAttr{Unshareflags: unix.CLONE_NEWNS}
		}
		if plan != nil {
			dir, err := makeViewDir()
			if err != nil {
				t.Fatal(err)
			}
			defer os.RemoveAll(dir)
			spec, err := writeViewSpec(dir, viewSpec{Root: root, UID: 7000, GID: 7000, Plan: *plan, Base: filepath.Join(dir, "view")})
			if err != nil {
				t.Fatal(err)
			}
			cmd.Env = append(os.Environ(), scopeViewEnv+"="+spec)
		}
		t0 := time.Now()
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("%v: %v\n%s", cmd.Args, err, out)
		}
		return time.Since(t0)
	}
	entries, err := workspaceEntries(root)
	if err != nil {
		t.Fatal(err)
	}
	empty := planView(entries, nil, nil, nil)
	demo := planView(entries, []string{"**/.env*"}, []string{"README.md"}, []string{"parser.py"})
	variants := []struct {
		name  string
		newNS bool
		plan  *viewPlan
		shim  bool
	}{
		{"A sh as root", false, nil, false},
		{"B shim, drop, sh", false, nil, true},
		{"C B in a new mount namespace", true, nil, true},
		{"D C with an empty view", true, &empty, true},
		{"E C with the demo's view", true, &demo, true},
	}
	var prev time.Duration
	for _, v := range variants {
		var ds []time.Duration
		for i := 0; i < n; i++ {
			if v.shim && !v.newNS && v.plan == nil {
				// B: the shim with no namespace and no view.
				cmd := exec.Command(os.Args[0], ShimArg, testExecID, testExecID, t.TempDir(), "sbx", "-", "--", "/bin/sh", "-c", "true")
				cmd.Dir = "/"
				t0 := time.Now()
				if out, err := cmd.CombinedOutput(); err != nil {
					t.Fatalf("shim: %v\n%s", err, out)
				}
				ds = append(ds, time.Since(t0))
				continue
			}
			ds = append(ds, start(v.newNS, v.plan))
		}
		sort.Slice(ds, func(i, j int) bool { return ds[i] < ds[j] })
		med := ds[n/2]
		t.Logf("%-32s median %7.2f ms  p90 %7.2f ms  step %+7.2f ms", v.name, ms(med), ms(ds[n*9/10]), ms(med-prev))
		prev = med
	}
}

func ms(d time.Duration) float64 { return float64(d.Microseconds()) / 1000 }
