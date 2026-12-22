package main

import (
	"context"
	"encoding/json"
	"path/filepath"
	"testing"
	"time"

	"github.com/osixia/atoll/agent/internal/admin"
	"github.com/osixia/atoll/agent/internal/policystore"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"github.com/osixia/atoll/contracts/policy"
)

// adminCodeRequired of the configuration of the computer: absent, nothing
// required; given without a code, every reserved function refused, lifting
// it included, until a code is chosen, which is then not removed while it
// stays; lifted in the administrator mode, no longer kept for it.
func TestAdminCodeRequired(t *testing.T) {
	dir := t.TempDir()
	store, err := policystore.Open(filepath.Join(dir, "policy"))
	if err != nil {
		t.Fatal(err)
	}
	a, err := admin.Open(filepath.Join(dir, "admin.json"))
	if err != nil {
		t.Fatal(err)
	}
	a.RequireCode(codeRequiredBy(store))
	call := withAdmin(withPolicy(func(context.Context, *agentv1.Request) *agentv1.Response { return &agentv1.Response{} }, store, func() string { return "1000" }, nil, nil, nil, nil), a)
	ctx := context.Background()
	computer := func(required bool) []byte {
		data, _ := json.Marshal(policy.Computer{AdminCodeRequired: &policy.Setting[bool]{Value: required}})
		return data
	}
	if r := call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_SET_COMPUTER, Computer: computer(false)}); r.Error != "" || r.Admin.CodeRequired || !r.Admin.Open {
		t.Fatalf("not required: %q %v", r.Error, r.Admin)
	}
	if r := call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_SET_COMPUTER, Computer: computer(true)}); r.Error != "" || !r.Admin.CodeRequired || r.Admin.Open {
		t.Fatalf("required: %q %v", r.Error, r.Admin)
	}
	if r := call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_SET_COMPUTER, Computer: computer(false)}); r.Error != errCodeRequired.Error() || !store.Computer().AdminCodeRequiredOn() {
		t.Fatalf("lifted without a code: %q", r.Error)
	}
	if r := call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_SET_ADMIN_CODE, AdminCode: "une phrase assez longue"}); r.Error != "" || !r.Admin.Protected || !r.Admin.Open || r.Admin.CodeRequired {
		t.Fatalf("code chosen: %q %v", r.Error, r.Admin)
	}
	if r := call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_SET_ADMIN_CODE, AdminCurrentCode: "une phrase assez longue"}); r.Error != admin.ErrCodeRequired.Error() || !r.Admin.Protected {
		t.Fatalf("code removed while required: %q %v", r.Error, r.Admin)
	}
	if r := call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_SET_COMPUTER, Computer: computer(false)}); r.Error != "" || store.Computer().AdminCodeRequiredOn() {
		t.Fatalf("lifted with the code: %q", r.Error)
	}
	if r := call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_SET_ADMIN_CODE, AdminCurrentCode: "une phrase assez longue"}); r.Error == admin.ErrCodeRequired.Error() || r.Admin.CodeRequired {
		t.Fatalf("code removed once lifted: %q %v", r.Error, r.Admin)
	}
}

// Required by the MDM, locked for everyone: the administrator, once the
// code chosen, does not lift it.
func TestAdminCodeRequiredByMDM(t *testing.T) {
	dir := t.TempDir()
	store, err := policystore.Open(filepath.Join(dir, "policy"))
	if err != nil {
		t.Fatal(err)
	}
	anchor := policy.MDMAnchor{Authorities: testOrg.Authorities(), Computer: "poste-01"}
	document, _ := json.Marshal(policy.Computer{AdminCodeRequired: &policy.Setting[bool]{Value: true}})
	raw, err := policy.SignMDM(policy.MDMDocument{Computer: anchor.Computer, Kind: policy.MDMComputer, Revision: 1, Locks: map[string]policy.Lock{"adminCodeRequired": policy.LockAll}, Document: document}, testMDMKey)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.InstallMDM(anchor, [][]byte{raw}, nil, time.Now()); err != nil {
		t.Fatal(err)
	}
	a, err := admin.Open(filepath.Join(dir, "admin.json"))
	if err != nil {
		t.Fatal(err)
	}
	a.RequireCode(codeRequiredBy(store))
	call := withAdmin(withPolicy(func(context.Context, *agentv1.Request) *agentv1.Response { return &agentv1.Response{} }, store, func() string { return "1000" }, nil, nil, nil, nil), a)
	ctx := context.Background()
	if r := call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_POLICY}); !r.Admin.CodeRequired || r.Admin.Open {
		t.Fatalf("required by the MDM: %v", r.Admin)
	}
	if r := call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_SET_ADMIN_CODE, AdminCode: "une phrase assez longue"}); r.Error != "" || !r.Admin.Open {
		t.Fatalf("code chosen: %q %v", r.Error, r.Admin)
	}
	lifted, _ := json.Marshal(policy.Computer{AdminCodeRequired: &policy.Setting[bool]{Value: false}})
	if r := call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_SET_COMPUTER, Computer: lifted}); r.Error == "" || !store.Computer().AdminCodeRequiredOn() {
		t.Fatalf("lifted against the MDM: %q", r.Error)
	}
}
