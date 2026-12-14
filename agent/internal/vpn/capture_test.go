package vpn

import (
	"context"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"slices"
	"testing"
)

func TestCapturePolicyIsAgentOwnedAndInitiallyClosed(t *testing.T) {
	s := testService(t, AllRights)
	s.CaptureChoice = true
	if len(s.Snapshot().CaptureAllowed) != 0 {
		t.Fatal("capture initially allowed")
	}
	call := func(id string, on bool) *agentv1.Response {
		return s.Call(context.Background(), &agentv1.Request{Action: agentv1.Action_ACTION_SET_CAPTURE, Environment: id, Enabled: on})
	}
	for _, id := range []string{"unknown", HostEnvironment, ""} {
		if call(id, true).Error == "" {
			t.Fatalf("capture allowed for %q", id)
		}
	}
	if r := call("debian", true); r.Error != "" || !slices.Equal(r.CaptureAllowed, []string{"debian"}) {
		t.Fatal(r)
	}
	// Repeated grants do not expand or duplicate the permission.
	if r := call("debian", true); len(r.CaptureAllowed) != 1 {
		t.Fatal(r)
	}
	reloaded, err := Open(s.path, s.environments, &fakeDriver{})
	if err != nil || !slices.Equal(reloaded.Snapshot().CaptureAllowed, []string{"debian"}) {
		t.Fatalf("policy not persisted: %v", err)
	}
	if r := call("debian", false); r.Error != "" || len(r.CaptureAllowed) != 0 {
		t.Fatal(r)
	}
	s.CaptureChoice = false
	if r := call("debian", true); r.Error == "" {
		t.Fatal("capture choice bypassed")
	}
}
