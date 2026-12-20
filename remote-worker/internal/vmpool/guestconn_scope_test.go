package vmpool

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"time"
)

// The call's scope (aiac-intent #248) reaches the guest's request, and an unscoped request carries no key.
func TestGuestRequestCarriesTheScope(t *testing.T) {
	now := time.Unix(0, 0)
	req := guestRequest(Command{Command: "pytest -q", Hide: []string{"**/.env*", "notes/**"}}, 1024, now)
	if !reflect.DeepEqual(req.Hide, []string{"**/.env*", "notes/**"}) {
		t.Fatalf("req.Hide = %v", req.Hide)
	}
	plain, err := json.Marshal(guestRequest(Command{Command: "ls"}, 1024, now))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(plain), `"hide"`) {
		t.Fatalf("an unscoped request must stay byte-identical to today's: %s", plain)
	}
}
