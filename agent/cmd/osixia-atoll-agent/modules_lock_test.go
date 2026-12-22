package main

import (
	"context"
	"errors"
	"testing"

	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
)

// The lock of the modules not set on our ISO is said in every response;
// set, or in an added session, nothing (ARCHITECTURE.md 10.7).
func TestModulesLockNotice(t *testing.T) {
	inner := func(context.Context, *agentv1.Request) *agentv1.Response { return &agentv1.Response{} }
	failed := func(r *agentv1.Response) bool {
		for _, c := range r.Diagnostics {
			if c.Id == "modules" && c.State == agentv1.DiagnosticState_DIAGNOSTIC_STATE_FAILED {
				return true
			}
		}
		return false
	}
	snapshot := &agentv1.Request{Action: agentv1.Action_ACTION_SNAPSHOT}
	for name, c := range map[string]struct {
		iso   bool
		value string
		err   error
		want  bool
	}{
		"locked":     {true, "1\n", nil, false},
		"not locked": {true, "0\n", nil, true},
		"unreadable": {true, "", errors.New("no"), true},
		"added":      {false, "0\n", nil, false},
	} {
		reads := 0
		call := modulesLockNotice(inner, c.iso, func() ([]byte, error) { reads++; return []byte(c.value), c.err })
		if got := failed(call(context.Background(), snapshot)); got != c.want {
			t.Errorf("%s: %v", name, got)
		}
		call(context.Background(), snapshot)
		if c.iso && reads != 1 || !c.iso && reads != 0 {
			t.Errorf("%s: read %d times", name, reads)
		}
	}
	diagnostics := modulesLockNotice(inner, true, func() ([]byte, error) { return []byte("0"), nil })
	if failed(diagnostics(context.Background(), &agentv1.Request{Action: agentv1.Action_ACTION_DIAGNOSTICS})) {
		t.Error("in the fixed components of the diagnostics")
	}
}
