package vmpool

import (
	"context"
	"errors"
	"reflect"
	"sync"
	"testing"
	"time"
)

// The workspace's normalised mark (aiac-intent #276): the pool vouches to the guest that a scoped command may
// skip the ownership pass only when the last Exec on the run was a scoped command that ended.

var scope = Exec{Command: "pytest -q", TimeoutS: 5, Hide: []string{"**/.env*"}, Write: []string{"parser.py"}}

// vouches runs each Exec in order on its key and returns what each guest request said about the mark.
func vouches(t *testing.T, p Pool, lc *fakeLauncher, results []func() (Result, error), steps ...struct {
	key string
	e   Exec
}) []bool {
	t.Helper()
	var mu sync.Mutex
	var got []bool
	n := 0
	lc.setRunFn(func(v *fakeVM, c Command, out Sink) (Result, error) {
		mu.Lock()
		defer mu.Unlock()
		got = append(got, c.WorkspaceNormalised)
		i := n
		n++
		if i < len(results) && results[i] != nil {
			return results[i]()
		}
		return Result{ExitCode: 0}, nil
	})
	for i, s := range steps {
		s.e.ReqID = uint64(i + 1)
		_, _ = p.Exec(context.Background(), s.key, s.e, discardingSink{})
	}
	return got
}

type step = struct {
	key string
	e   Exec
}

func TestASecondScopedCommandIsVouchedNormalised(t *testing.T) {
	p, lc, _ := testSerializingPool(t)
	got := vouches(t, p, lc, nil, step{"run-a", scope}, step{"run-a", scope}, step{"run-a", scope})
	if want := []bool{false, true, true}; !reflect.DeepEqual(got, want) {
		t.Fatalf("vouched = %v, want %v", got, want)
	}
}

func TestAnUnscopedCommandClearsTheMark(t *testing.T) {
	p, lc, _ := testSerializingPool(t)
	plain := Exec{Command: "ls", TimeoutS: 5}
	got := vouches(t, p, lc, nil, step{"run-a", scope}, step{"run-a", plain}, step{"run-a", scope}, step{"run-a", scope})
	if want := []bool{false, false, false, true}; !reflect.DeepEqual(got, want) {
		t.Fatalf("vouched = %v, want %v (an unscoped command runs as root, so the next scoped one normalises)", got, want)
	}
}

func TestAScopedCommandThatFailsOrIsAbortedLeavesNoMark(t *testing.T) {
	for name, fail := range map[string]func() (Result, error){
		"a guest error": func() (Result, error) { return Result{}, &guestError{msg: "guest-agent: scope: list the workspace"} },
		"aborted":       func() (Result, error) { return Result{Aborted: true}, nil },
		"a transport error": func() (Result, error) {
			return Result{}, errors.New("vsock: connection reset")
		},
	} {
		t.Run(name, func(t *testing.T) {
			p, lc, _ := testSerializingPool(t)
			got := vouches(t, p, lc, []func() (Result, error){fail}, step{"run-a", scope}, step{"run-a", scope})
			if want := []bool{false, false}; !reflect.DeepEqual(got, want) {
				t.Fatalf("vouched = %v, want %v", got, want)
			}
		})
	}
}

func TestTheMarkIsPerRun(t *testing.T) {
	p, lc, _ := testSerializingPool(t)
	got := vouches(t, p, lc, nil, step{"run-a", scope}, step{"run-b", scope}, step{"run-a", scope}, step{"run-b", scope})
	if want := []bool{false, false, true, true}; !reflect.DeepEqual(got, want) {
		t.Fatalf("vouched = %v, want %v", got, want)
	}
}

// Where Execs are not serialised per run (Cloud Hypervisor), another Exec can change the workspace while a
// scoped one runs, so the pool never vouches.
func TestAPoolThatDoesNotSerialiseNeverVouches(t *testing.T) {
	p, lc, _ := testPool(t)
	got := vouches(t, p, lc, nil, step{"run-a", scope}, step{"run-a", scope})
	if want := []bool{false, false}; !reflect.DeepEqual(got, want) {
		t.Fatalf("vouched = %v, want %v", got, want)
	}
}

func TestGuestRequestCarriesTheMarkOnlyWhenSet(t *testing.T) {
	if !guestRequest(Command{Command: "x", Hide: []string{"a"}, WorkspaceNormalised: true}, 1, time.Unix(0, 0)).WorkspaceNormalised {
		t.Fatal("the mark did not reach the guest's request")
	}
}
