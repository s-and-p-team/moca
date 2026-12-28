//go:build linux || darwin

package control

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

var lend = []Grant{{Credential: "company-api", Host: "api.example.internal:443",
	PathPrefix: "/customers/acme/", Methods: []string{"GET"}}}

// Rebind sets and clears a registered VM's grant on the handler, field by field (aiac-intent #281).
func TestRebindSetsAndClearsTheGrant(t *testing.T) {
	dir := shortDir(t)
	h := newRecorder()
	startServer(t, filepath.Join(dir, "c.sock"), []int{os.Getuid()}, h)
	c := NewClient(filepath.Join(dir, "c.sock"))
	defer c.Close()
	_, _, f := vmListener(t, dir, "vm.sock")
	if err := c.Register(ctx(t), "vm-1", "run-a", nil, f); err != nil {
		t.Fatal(err)
	}
	recv(t, h.regs)

	if err := c.Rebind(ctx(t), "vm-1", lend); err != nil {
		t.Fatal(err)
	}
	if got := recv(t, h.rebinds); got.vmID != "vm-1" || !reflect.DeepEqual(got.grant, lend) {
		t.Fatalf("handler got %+v, want vm-1 %+v", got, lend)
	}
	if err := c.Rebind(ctx(t), "vm-1", nil); err != nil {
		t.Fatal(err)
	}
	if got := recv(t, h.rebinds); got.vmID != "vm-1" || len(got.grant) != 0 {
		t.Fatalf("clear reached the handler as %+v", got)
	}
}

// A Rebind of a VM the client never registered is refused before it leaves the client.
func TestClientRefusesARebindOfAnUnregisteredVM(t *testing.T) {
	dir := shortDir(t)
	h := newRecorder()
	startServer(t, filepath.Join(dir, "c.sock"), []int{os.Getuid()}, h)
	c := NewClient(filepath.Join(dir, "c.sock"))
	defer c.Close()
	var re *RefusalError
	if err := c.Rebind(ctx(t), "vm-9", lend); !errors.As(err, &re) || re.Code != CodeUnknownVM {
		t.Fatalf("err = %v, want unknown_vm", err)
	}
	select {
	case got := <-h.rebinds:
		t.Fatalf("handler saw %+v", got)
	default:
	}
}

// The server refuses a Rebind of a VM another connection owns, or none: a stale connection cannot change
// the grant of a VM a redialled one now serves.
func TestServerRefusesARebindFromAConnectionThatDoesNotOwnTheVM(t *testing.T) {
	dir := shortDir(t)
	h := newRecorder()
	ctlPath := filepath.Join(dir, "c.sock")
	startServer(t, ctlPath, []int{os.Getuid()}, h)
	_, _, f := vmListener(t, dir, "vm.sock")
	owner := NewClient(ctlPath)
	defer owner.Close()
	if err := owner.Register(ctx(t), "vm-1", "run-a", nil, f); err != nil {
		t.Fatal(err)
	}
	recv(t, h.regs)

	// A second client that holds no registration of vm-1 forges one locally, so its Rebind reaches the
	// server: the server must judge by the connection, not by the client's say-so.
	other := NewClient(ctlPath)
	defer other.Close()
	other.mu.Lock()
	other.live["vm-1"] = &liveReg{sid: "run-a", fd: -1}
	other.mu.Unlock()
	var re *RefusalError
	err := other.Rebind(ctx(t), "vm-1", lend)
	other.mu.Lock()
	delete(other.live, "vm-1") // so Close does not close fd -1
	other.mu.Unlock()
	if !errors.As(err, &re) || re.Code != CodeUnknownVM {
		t.Fatalf("err = %v, want unknown_vm", err)
	}
	select {
	case got := <-h.rebinds:
		t.Fatalf("handler saw %+v", got)
	default:
	}
}

// A moca-egress restart in the middle of a granted call replays the VM's grant after its Register, and a
// cleared grant is not replayed.
func TestRedialReplaysTheCurrentGrant(t *testing.T) {
	dir := shortDir(t)
	ctlPath := filepath.Join(dir, "c.sock")
	h1 := newRecorder()
	s1 := startServer(t, ctlPath, []int{os.Getuid()}, h1)
	c := NewClient(ctlPath)
	defer c.Close()
	_, _, f1 := vmListener(t, dir, "vm1.sock")
	_, _, f2 := vmListener(t, dir, "vm2.sock")
	for _, vm := range []struct {
		id string
		f  *os.File
	}{{"vm-1", f1}, {"vm-2", f2}} {
		if err := c.Register(ctx(t), vm.id, "run-a", nil, vm.f); err != nil {
			t.Fatal(err)
		}
		recv(t, h1.regs)
	}
	if err := c.Rebind(ctx(t), "vm-1", lend); err != nil {
		t.Fatal(err)
	}
	recv(t, h1.rebinds)
	if err := c.Rebind(ctx(t), "vm-2", lend); err != nil {
		t.Fatal(err)
	}
	recv(t, h1.rebinds)
	if err := c.Rebind(ctx(t), "vm-2", nil); err != nil {
		t.Fatal(err)
	}
	recv(t, h1.rebinds)

	s1.Close()
	h2 := newRecorder()
	startServer(t, ctlPath, []int{os.Getuid()}, h2)
	// Any call redials (or the heal loop already has): either way both VMs are replayed.
	if err := c.Unregister(ctx(t), "vm-other"); err != nil {
		t.Fatal(err)
	}
	regs := map[string]bool{recv(t, h2.regs).vmID: true, recv(t, h2.regs).vmID: true}
	if !regs["vm-1"] || !regs["vm-2"] {
		t.Fatalf("replayed %v", regs)
	}
	// The replay ran inside the call that redialled (connect, under the client's lock), so whatever it sent
	// the handler has already seen: a missing grant fails here, not at the suite's deadline.
	select {
	case got := <-h2.rebinds:
		if got.vmID != "vm-1" || !reflect.DeepEqual(got.grant, lend) {
			t.Fatalf("replayed grant %+v, want vm-1 %+v", got, lend)
		}
	default:
		t.Fatal("vm-1's grant was not replayed after the redial")
	}
	select {
	case got := <-h2.rebinds:
		t.Fatalf("a cleared grant was replayed: %+v", got)
	default:
	}
}
