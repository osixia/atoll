package main

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/osixia/atoll/agent/internal/admin"
	"github.com/osixia/atoll/agent/internal/policystore"
	"github.com/osixia/atoll/agent/internal/vpn"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"github.com/osixia/atoll/contracts/policy"
)

func TestAdminLimitFollowsComputer(t *testing.T) {
	a, err := admin.Open(filepath.Join(t.TempDir(), "admin.json"))
	if err != nil {
		t.Fatal(err)
	}
	store, err := policystore.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	computer := func(n int) policy.Computer {
		return policy.Computer{AdminMinutes: &policy.Setting[int]{Value: n}}
	}
	if _, err := store.SetComputer(computer(5)); err != nil {
		t.Fatal(err)
	}
	store.OnAdminMinutesChanged(a.SetDurationMinutes)
	if err := a.SetCode("une phrase assez longue"); err != nil {
		t.Fatal(err)
	}
	until := a.State().Until
	if _, err := store.SetComputer(computer(3)); err != nil {
		t.Fatal(err)
	}
	if got := until.Sub(a.State().Until); got != 2*time.Minute {
		t.Fatalf("local edit shortened mode by %v", got)
	}
	if _, err := store.SetComputer(computer(1)); err != nil {
		t.Fatal(err)
	}
	if got := until.Sub(a.State().Until); got != 4*time.Minute {
		t.Fatalf("computer policy shortened mode by %v", got)
	}
}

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
	for _, r := range []*agentv1.Request{add, {Action: agentv1.Action_ACTION_PREVIEW_ISLET_CLEANUP}, {Action: agentv1.Action_ACTION_CLEAN_ISLET_IMAGES}, {Action: agentv1.Action_ACTION_FORGET_GUEST_SERVICE}, {Action: agentv1.Action_ACTION_TAKE_JOURNAL_KEY}, {Action: agentv1.Action_ACTION_RETURN_SYSTEM}, {Action: agentv1.Action_ACTION_WITHDRAW_SYSTEM_RETURN}, {Action: agentv1.Action_ACTION_REMOVE_ISLET}, {Action: agentv1.Action_ACTION_AUTHORIZE_ISLET_RESET}, {Action: agentv1.Action_ACTION_ADD_CATALOG}, {Action: agentv1.Action_ACTION_REMOVE_CATALOG}, {Action: agentv1.Action_ACTION_SET_POLICY}, {Action: agentv1.Action_ACTION_CHANGE_COMPUTER_VPN_KEY}, {Action: agentv1.Action_ACTION_SET_TUNNELS_ONLY, Environment: vpn.HostEnvironment, Enabled: true}} {
		if response := call(ctx, r); response.Error == "" || response.Admin.Open {
			t.Fatalf("%v passed closed", r.Action)
		}
	}
	if passed != 1 {
		t.Fatal("a reserved function reached the agent")
	}
	// An islet the system asks for the policy: the agent decides on it.
	if r := call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_ADD_ISLET, IsletInstance: "travail"}); r.Error != "" || r.Admin.Open || passed != 2 {
		t.Fatalf("an instance of the policy stopped: %v", r)
	}
	passed--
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
