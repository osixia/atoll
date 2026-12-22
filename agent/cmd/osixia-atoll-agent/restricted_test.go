package main

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"path/filepath"
	"testing"

	"github.com/osixia/atoll/agent/internal/admin"
	"github.com/osixia/atoll/agent/internal/policystore"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"github.com/osixia/atoll/contracts/policy"
)

// Diffusion Restreinte set by the administrator of a computer without a
// code: every reserved function refused, saying a code is required, until
// one is chosen, which then stays; nothing told « À propos » without an
// MDM.
func TestRestrictedRequiresTheCode(t *testing.T) {
	dir := t.TempDir()
	store, err := policystore.Open(filepath.Join(dir, "policy"))
	if err != nil {
		t.Fatal(err)
	}
	a, err := admin.Open(filepath.Join(dir, "admin.json"))
	if err != nil {
		t.Fatal(err)
	}
	a.RequireCode(store.RestrictedDistribution)
	call := withAdmin(withPolicy(func(context.Context, *agentv1.Request) *agentv1.Response { return &agentv1.Response{} }, store, func() string { return "1000" }, nil, nil, nil, nil), a)
	ctx := context.Background()
	org, _ := json.Marshal(policy.Organization{RestrictedDistribution: true})
	if r := call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_SET_ORGANIZATION, Organization: org}); r.Error != "" || !r.Admin.CodeRequired || r.Admin.Open {
		t.Fatalf("set: %q %v", r.Error, r.Admin)
	}
	computer, _ := json.Marshal(policy.Computer{})
	if r := call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_SET_COMPUTER, Computer: computer}); r.Error != errCodeRequired.Error() {
		t.Fatalf("reserved without code: %q", r.Error)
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
	// Lifting it is reserved, as the rest of the organisation: refused
	// with the mode closed, done with it open.
	call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_ADMIN_LOCK})
	lifted, _ := json.Marshal(policy.Organization{})
	if r := call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_SET_ORGANIZATION, Organization: lifted}); r.Error != errReserved.Error() || !store.RestrictedDistribution() {
		t.Fatalf("lifted with the mode closed: %q", r.Error)
	}
	if r := call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_ADMIN_UNLOCK, AdminCode: "une phrase assez longue"}); r.Error != "" {
		t.Fatalf("unlock: %q", r.Error)
	}
	if r := call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_SET_ORGANIZATION, Organization: lifted}); r.Error != "" || store.RestrictedDistribution() || r.Admin.CodeRequired {
		t.Fatalf("not lifted with the mode open: %q %v", r.Error, r.Admin)
	}
}

// With an MDM, « À propos » is told what it sees, more in Diffusion
// Restreinte.
func TestOrganizationView(t *testing.T) {
	store, err := policystore.Open(filepath.Join(t.TempDir(), "policy"))
	if err != nil {
		t.Fatal(err)
	}
	installTestMDM(t, store, "1000")
	call := withPolicy(func(context.Context, *agentv1.Request) *agentv1.Response { return &agentv1.Response{} }, store, func() string { return "1000" }, nil, nil, nil, nil)
	ctx := context.Background()
	if r := call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_POLICY}); r.OrganizationView != agentv1.OrganizationView_ORGANIZATION_VIEW_STANDARD {
		t.Fatalf("managed: %v", r.OrganizationView)
	}
	anchor := policy.MDMAnchor{Key: testMDMKey.Public().(ed25519.PublicKey), Computer: "poste-01"}
	data, _ := json.Marshal(policy.Organization{Name: "Exemple", RestrictedDistribution: true})
	raw, err := policy.SignMDM(policy.MDMDocument{Computer: anchor.Computer, Kind: policy.MDMOrganization, Revision: 1, Document: data}, testMDMKey)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.InstallMDM(anchor, [][]byte{raw}); err != nil {
		t.Fatal(err)
	}
	if r := call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_POLICY}); r.OrganizationView != agentv1.OrganizationView_ORGANIZATION_VIEW_RESTRICTED {
		t.Fatalf("restricted: %v", r.OrganizationView)
	}
}
