package main

import (
	"testing"

	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
)

func TestLendPreferenceAccess(t *testing.T) {
	r := &agentv1.Request{Action: agentv1.Action_ACTION_SET_LEND_PREFERENCE}
	if !lockedActions[r.Action] {
		t.Fatal("preference available while locked")
	}
	for _, mode := range []string{"always", "ask", "never"} {
		r.Id = mode
		if reserved(r) != (mode == "always") {
			t.Fatalf("incorrect access for %s", mode)
		}
	}
}
