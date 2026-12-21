package desktop

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/osixia/atoll/contracts/policy"
	"github.com/osixia/atoll/ui/internal/agentclient"
)

// The locks of the MDM reach the interface in one map, from the three
// documents, for it to say who set what; none without an MDM.
func TestMDMLocksShown(t *testing.T) {
	a := &App{}
	a.takeDocuments(agentclient.Documents{})
	if locks := a.mdmLocks(); locks != nil {
		t.Fatalf("without an MDM: %v", locks)
	}
	a.takeDocuments(agentclient.Documents{
		Policy:       policy.Policy{Locked: map[string]policy.Lock{"usb": policy.LockAll, "camera": policy.LockPerson, "catalogs": policy.LockPerson}},
		Computer:     policy.Computer{Locked: map[string]policy.Lock{"export": policy.LockAll}},
		Organization: policy.Organization{Locked: map[string]policy.Lock{"name": policy.LockAll, "publicCatalogs": policy.LockAll}},
	})
	locks := a.mdmLocks()
	want := map[string]policy.Lock{"usb": policy.LockAll, "camera": policy.LockPerson, "export": policy.LockAll, "name": policy.LockAll, "publicCatalogs": policy.LockAll, "catalogs": policy.LockPerson}
	if len(locks) != len(want) {
		t.Fatalf("locks: %v", locks)
	}
	for key, lock := range want {
		if locks[key] != lock {
			t.Fatalf("%s: %q, want %q", key, locks[key], lock)
		}
	}
	data, err := json.Marshal(State{Locked: locks})
	if err != nil || !strings.Contains(string(data), `"locked":{`) || !strings.Contains(string(data), `"camera":"person"`) {
		t.Fatalf("state: %s %v", data, err)
	}
}
