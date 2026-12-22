package main

import (
	"context"
	"testing"

	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
)

// AppArmor off in an added session is said in every response; on, or on
// our ISO, nothing (ARCHITECTURE.md 10.7).
func TestAppArmorOffNotice(t *testing.T) {
	inner := func(context.Context, *agentv1.Request) *agentv1.Response { return &agentv1.Response{} }
	failed := func(r *agentv1.Response) bool {
		for _, c := range r.Diagnostics {
			if c.Id == "apparmor" && c.State == agentv1.DiagnosticState_DIAGNOSTIC_STATE_FAILED {
				return true
			}
		}
		return false
	}
	snapshot := &agentv1.Request{Action: agentv1.Action_ACTION_SNAPSHOT}
	for name, c := range map[string]struct {
		iso, active, want bool
	}{
		"added, off": {false, false, true},
		"added, on":  {false, true, false},
		"ISO, off":   {true, false, false},
		"ISO, on":    {true, true, false},
	} {
		reads := 0
		call := appArmorOffNotice(inner, c.iso, func() bool { reads++; return c.active })
		if got := failed(call(context.Background(), snapshot)); got != c.want {
			t.Errorf("%s: %v", name, got)
		}
		call(context.Background(), snapshot)
		if reads > 1 {
			t.Errorf("%s: read %d times", name, reads)
		}
	}
	diagnostics := appArmorOffNotice(inner, false, func() bool { return false })
	if failed(diagnostics(context.Background(), &agentv1.Request{Action: agentv1.Action_ACTION_DIAGNOSTICS})) {
		t.Error("in the fixed components of the diagnostics")
	}
}
