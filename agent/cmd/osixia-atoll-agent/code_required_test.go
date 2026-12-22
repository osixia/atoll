package main

import (
	"context"
	"encoding/json"
	"path/filepath"
	"sync/atomic"
	"testing"

	"github.com/osixia/atoll/agent/internal/admin"
	"github.com/osixia/atoll/agent/internal/policystore"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"github.com/osixia/atoll/contracts/policy"
)

// An administrator code required on a computer without one: every
// reserved function refused, saying a code is required, until one is
// chosen, which then stays. What requires it is still to be decided
// (ARCHITECTURE.md 1): required stands for it.
func TestCodeRequired(t *testing.T) {
	dir := t.TempDir()
	store, err := policystore.Open(filepath.Join(dir, "policy"))
	if err != nil {
		t.Fatal(err)
	}
	a, err := admin.Open(filepath.Join(dir, "admin.json"))
	if err != nil {
		t.Fatal(err)
	}
	var required atomic.Bool
	a.RequireCode(required.Load)
	call := withAdmin(withPolicy(func(context.Context, *agentv1.Request) *agentv1.Response { return &agentv1.Response{} }, store, func() string { return "1000" }, nil, nil, nil, nil), a)
	ctx := context.Background()
	computer, _ := json.Marshal(policy.Computer{})
	required.Store(true)
	if r := call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_SET_COMPUTER, Computer: computer}); r.Error != errCodeRequired.Error() || !r.Admin.CodeRequired || r.Admin.Open {
		t.Fatalf("reserved without code: %q %v", r.Error, r.Admin)
	}
	if r := call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_POLICY}); r.OrganizationView != agentv1.OrganizationView_ORGANIZATION_VIEW_UNSPECIFIED {
		t.Fatalf("view without an MDM: %v", r.OrganizationView)
	}
	if r := call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_SET_ADMIN_CODE, AdminCode: "une phrase assez longue"}); r.Error != "" || !r.Admin.Protected || !r.Admin.Open || r.Admin.CodeRequired {
		t.Fatalf("code: %q %v", r.Error, r.Admin)
	}
	if r := call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_SET_ADMIN_CODE, AdminCurrentCode: "une phrase assez longue"}); r.Error != admin.ErrCodeRequired.Error() || !r.Admin.Protected {
		t.Fatalf("code removed: %q %v", r.Error, r.Admin)
	}
	if r := call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_SET_COMPUTER, Computer: computer}); r.Error != "" {
		t.Fatalf("reserved with the code: %q", r.Error)
	}
}

// With an MDM, « À propos » is told what it sees, always the same.
func TestOrganizationView(t *testing.T) {
	store, err := policystore.Open(filepath.Join(t.TempDir(), "policy"))
	if err != nil {
		t.Fatal(err)
	}
	installTestMDM(t, store, "1000")
	call := withPolicy(func(context.Context, *agentv1.Request) *agentv1.Response { return &agentv1.Response{} }, store, func() string { return "1000" }, nil, nil, nil, nil)
	if r := call(context.Background(), &agentv1.Request{Action: agentv1.Action_ACTION_POLICY}); r.OrganizationView != agentv1.OrganizationView_ORGANIZATION_VIEW_STANDARD {
		t.Fatalf("managed: %v", r.OrganizationView)
	}
}

// An organisation document that still carries restrictedDistribution is
// refused, as any unknown field, by the administrator as from the MDM.
func TestRestrictedDistributionGone(t *testing.T) {
	if _, err := policy.ParseOrganization([]byte(`{"restrictedDistribution":true}`)); err == nil {
		t.Fatal("restrictedDistribution read")
	}
}
