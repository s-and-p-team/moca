package vmpool

import (
	"context"
	"errors"
	"reflect"
	"sync"
	"testing"

	wexec "github.com/rossoctl/moca/remote-worker/internal/exec"
)

// grantLog records, in order, what the pool did to a VM during one Exec: the grant set and cleared
// on its egress registration, its Resume, its Run and its Destroy (aiac-intent #281).
type grantLog struct {
	mu     sync.Mutex
	events []string
	// clearCtxErr is the ctx error the clearing RebindEgress saw.
	clearCtxErr error
}

func (g *grantLog) add(s string) { g.mu.Lock(); g.events = append(g.events, s); g.mu.Unlock() }
func (g *grantLog) get() []string {
	g.mu.Lock()
	defer g.mu.Unlock()
	return append([]string(nil), g.events...)
}

var demoGrant = []Grant{{Credential: "company-api", Host: "api.example.internal:443",
	PathPrefix: "/customers/acme/", Methods: []string{"GET"}}}

// grantPool is a pool whose fake VMs log every step, and whose RebindEgress fails with setErr on a set.
func grantPool(t *testing.T, setErr error) (Pool, *fakeLauncher, *grantLog) {
	t.Helper()
	p, lc, _ := testPool(t)
	g := &grantLog{}
	lc.setRebindFn(func(_ *fakeVM, ctx context.Context, grant []Grant) error {
		if len(grant) == 0 {
			g.mu.Lock()
			g.clearCtxErr = ctx.Err()
			g.mu.Unlock()
			g.add("clear")
			return nil
		}
		if !reflect.DeepEqual(grant, demoGrant) {
			t.Errorf("rebind with %+v, want %+v", grant, demoGrant)
		}
		g.add("rebind")
		return setErr
	})
	lc.setResumeFn(func(*fakeVM, context.Context) error { g.add("resume"); return nil })
	lc.setBeforeDestroy(func() { g.add("destroy") })
	return p, lc, g
}

func TestExecSetsTheGrantBeforeTheCommandAndClearsItAfter(t *testing.T) {
	p, lc, g := grantPool(t, nil)
	lc.setRunFn(func(_ *fakeVM, c Command, _ Sink) (Result, error) {
		g.add("run")
		return Result{}, nil
	})
	if _, err := p.Exec(context.Background(), "run-a", Exec{Command: "curl", Grant: demoGrant}, &capturingSink{}); err != nil {
		t.Fatal(err)
	}
	want := []string{"rebind", "resume", "run", "clear", "destroy"}
	if got := g.get(); !reflect.DeepEqual(got, want) {
		t.Fatalf("events %v, want %v", got, want)
	}
}

func TestExecWithoutAGrantNeverRebinds(t *testing.T) {
	p, _, g := grantPool(t, nil)
	if _, err := p.Exec(context.Background(), "run-a", Exec{Command: "true"}, &capturingSink{}); err != nil {
		t.Fatal(err)
	}
	if got, want := g.get(), []string{"resume", "destroy"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("events %v, want %v", got, want)
	}
}

// However the Exec ends, the grant is cleared before the VM goes.
func TestExecClearsTheGrantOnEveryEnding(t *testing.T) {
	cases := []struct {
		name   string
		resume error
		run    func(Command, context.CancelFunc) (Result, error)
		want   []string
	}{
		{name: "a failed command", run: func(Command, context.CancelFunc) (Result, error) {
			return Result{ExitCode: 3}, nil
		}, want: []string{"rebind", "resume", "run", "clear", "destroy"}},
		{name: "a guest error", run: func(Command, context.CancelFunc) (Result, error) {
			return Result{}, errors.New("guest went away")
		}, want: []string{"rebind", "resume", "run", "clear", "destroy"}},
		{name: "an abort", run: func(c Command, cancel context.CancelFunc) (Result, error) {
			cancel()
			<-c.ctxDone
			return Result{}, ErrAborted
		}, want: []string{"rebind", "resume", "run", "clear", "destroy"}},
		{name: "a failed resume", resume: errors.New("mount failed"),
			want: []string{"rebind", "resume", "clear", "destroy"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p, lc, g := grantPool(t, nil)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if tc.resume != nil {
				lc.setResumeFn(func(*fakeVM, context.Context) error { g.add("resume"); return tc.resume })
			}
			lc.setRunFn(func(_ *fakeVM, c Command, _ Sink) (Result, error) {
				g.add("run")
				return tc.run(c, cancel)
			})
			_, _ = p.Exec(ctx, "run-a", Exec{Command: "curl", Grant: demoGrant}, &capturingSink{})
			if got := g.get(); !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("events %v, want %v", got, tc.want)
			}
			g.mu.Lock()
			defer g.mu.Unlock()
			if g.clearCtxErr != nil {
				t.Fatalf("the clear ran on a dead context (%v): it would never reach egress", g.clearCtxErr)
			}
		})
	}
}

func TestExecWhoseGrantCannotBeSetFailsBeforeTheCommand(t *testing.T) {
	cases := []struct {
		name   string
		setErr error
		noEgr  bool
	}{
		{name: "a failed rebind", setErr: errors.New("egress refused: unknown_vm")},
		{name: "a VM without egress", noEgr: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p, lc, g := grantPool(t, tc.setErr)
			if tc.noEgr {
				lc.setRebindFn(nil)
			}
			lc.setRunFn(func(_ *fakeVM, c Command, _ Sink) (Result, error) {
				g.add("run")
				return Result{}, nil
			})
			_, err := p.Exec(context.Background(), "run-a", Exec{Command: "curl", Grant: demoGrant}, &capturingSink{})
			if got := ReasonOf(err); got != RefuseEgressGrant {
				t.Fatalf("err = %v (reason %q), want %s", err, got, RefuseEgressGrant)
			}
			for _, e := range g.get() {
				if e == "run" || e == "resume" {
					t.Fatalf("events %v: the guest was started although the grant was not set", g.get())
				}
			}
			if n := lc.liveCount(); n != 0 {
				t.Fatalf("%d VMs live after the refusal", n)
			}
		})
	}
}

// The worker's Spec.Grant reaches the VM's egress registration unchanged (runner.go: specGrant).
func TestRunnerPassesTheSpecGrantToTheVM(t *testing.T) {
	p, _, g := grantPool(t, nil) // grantPool's rebindFn fails the test on any grant but demoGrant
	_, err := Runner{Pool: p}.Run(context.Background(), wexec.Spec{
		ReqID: 1, Command: "curl", WorkspaceKey: "run-a",
		Grant: []wexec.Grant{{Credential: "company-api", Host: "api.example.internal:443",
			PathPrefix: "/customers/acme/", Methods: []string{"GET"}}},
	}, newFrameSink())
	if err != nil {
		t.Fatal(err)
	}
	if got, want := g.get(), []string{"rebind", "resume", "clear", "destroy"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("events %v, want %v", got, want)
	}
}
