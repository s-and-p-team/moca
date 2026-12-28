package vmpool

import (
	"context"
	"encoding/json"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	wexec "github.com/rossoctl/moca/remote-worker/internal/exec"
)

// The call's drop (aiac-intent #283) reaches the guest's request as `drop`, and a request without one carries no key.
func TestGuestRequestCarriesTheDrop(t *testing.T) {
	now := time.Unix(0, 0)
	req := guestRequest(Command{Command: "ls", Drop: []string{"customers/acme/**"}}, 1024, now)
	if !reflect.DeepEqual(req.Drop, []string{"customers/acme/**"}) {
		t.Fatalf("req.Drop = %v", req.Drop)
	}
	b, err := json.Marshal(req)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), `"drop":["customers/acme/**"]`) {
		t.Fatalf("the request's JSON has no drop: %s", b)
	}
	plain, err := json.Marshal(guestRequest(Command{Command: "ls"}, 1024, now))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(plain), `"drop"`) {
		t.Fatalf("a request without a drop must stay byte-identical to today's: %s", plain)
	}
}

// The worker's Spec.Drop reaches the guest's Command through the runner and the pool, scoped or not.
func TestRunnerPassesTheSpecDropToTheGuest(t *testing.T) {
	p, lc, _ := testSerializingPool(t)
	var mu sync.Mutex
	var got [][]string
	lc.setRunFn(func(v *fakeVM, c Command, out Sink) (Result, error) {
		mu.Lock()
		defer mu.Unlock()
		got = append(got, c.Drop)
		return Result{}, nil
	})
	drop := []string{"customers/acme/**", "customers/globex/**"}
	for i, s := range []wexec.Spec{
		{Command: "ls", Drop: drop},
		{Command: "pytest -q", Hide: []string{"**/.env*"}, Drop: drop},
		{Command: "ls"},
	} {
		s.ReqID, s.WorkspaceKey = uint64(i+1), "run-a"
		if _, err := (Runner{Pool: p}).Run(context.Background(), s, newFrameSink()); err != nil {
			t.Fatal(err)
		}
	}
	if want := [][]string{drop, drop, nil}; !reflect.DeepEqual(got, want) {
		t.Fatalf("the guest's drops = %v, want %v", got, want)
	}
}

// A drop is a root write on the workspace: its Exec is never vouched, even after a scoped command left the mark,
// and it leaves no mark, so the scoped command after it is not vouched either.
func TestADropIsNeverVouchedAndLeavesNoMark(t *testing.T) {
	p, lc, _ := testSerializingPool(t)
	dropScoped := scope
	dropScoped.Drop = []string{"customers/acme/**"}
	dropPlain := Exec{Command: "ls", TimeoutS: 5, Drop: []string{"customers/acme/**"}}
	got := vouches(t, p, lc, nil,
		step{"run-a", scope}, step{"run-a", scope}, // the mark is set: the second is vouched
		step{"run-a", dropScoped}, // a drop: not vouched
		step{"run-a", scope},      // nor the next one: the drop left no mark
		step{"run-a", scope},      // which did, so this one is
		step{"run-a", dropPlain},  // an unscoped drop
		step{"run-a", scope},
	)
	if want := []bool{false, true, false, false, true, false, false}; !reflect.DeepEqual(got, want) {
		t.Fatalf("vouched = %v, want %v", got, want)
	}
}
