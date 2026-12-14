package main

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/osixia/atoll/agent/internal/admin"
	"github.com/osixia/atoll/agent/internal/vpn"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
)

// A reserved function passes only while the mode is open; the state comes
// with every response, never the code.
func TestReservedNeedsTheMode(t *testing.T) {
	a, err := admin.Open(filepath.Join(t.TempDir(), "admin.json"))
	if err != nil {
		t.Fatal(err)
	}
	passed := 0
	call := withAdmin(func(_ context.Context, r *agentv1.Request) *agentv1.Response {
		if r.Action != agentv1.Action_ACTION_SNAPSHOT {
			passed++
		}
		return &agentv1.Response{}
	}, a)
	ctx := context.Background()
	add := &agentv1.Request{Action: agentv1.Action_ACTION_ADD_ISLET}
	if r := call(ctx, add); r.Error != "" || passed != 1 || !r.Admin.Open || r.Admin.Protected {
		t.Fatalf("without code: %v %d", r, passed)
	}
	if r := call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_SET_ADMIN_CODE, AdminCode: "une phrase assez longue"}); r.Error != "" || !r.Admin.Protected {
		t.Fatalf("code: %v", r)
	}
	call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_ADMIN_LOCK})
	for _, r := range []*agentv1.Request{add, {Action: agentv1.Action_ACTION_REMOVE_ISLET}, {Action: agentv1.Action_ACTION_AUTHORIZE_ISLET_RESET}, {Action: agentv1.Action_ACTION_ADD_CATALOG}, {Action: agentv1.Action_ACTION_REMOVE_CATALOG}, {Action: agentv1.Action_ACTION_SET_POLICY}, {Action: agentv1.Action_ACTION_SET_TUNNELS_ONLY, Environment: vpn.HostEnvironment, Enabled: true}} {
		if response := call(ctx, r); response.Error == "" || response.Admin.Open {
			t.Fatalf("%v passed closed", r.Action)
		}
	}
	if passed != 1 {
		t.Fatal("a reserved function reached the agent")
	}
	if r := call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_SET_TUNNELS_ONLY, Environment: "debian", Enabled: true}); r.Error != "" || passed != 2 {
		t.Fatal("an ordinary setting refused")
	}
	if r := call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_ADMIN_UNLOCK, AdminCode: "une phrase assez longue"}); r.Error != "" || !r.Admin.Open || r.Admin.Until == 0 {
		t.Fatalf("unlock: %v", r)
	}
	if r := call(ctx, add); r.Error != "" || passed != 3 {
		t.Fatalf("open, refused: %v", r)
	}
}
