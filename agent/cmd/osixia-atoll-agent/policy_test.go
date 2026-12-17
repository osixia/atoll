package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"path/filepath"
	"testing"

	"github.com/osixia/atoll/agent/internal/admin"
	"github.com/osixia/atoll/agent/internal/policystore"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"github.com/osixia/atoll/contracts/policy"
)

// The policies are read and changed through the local API, the change in
// the administrator mode only; the revision follows in every response.
func TestPolicyThroughTheAPI(t *testing.T) {
	dir := t.TempDir()
	store, err := policystore.Open(filepath.Join(dir, "policy"))
	if err != nil {
		t.Fatal(err)
	}
	a, err := admin.Open(filepath.Join(dir, "admin.json"))
	if err != nil {
		t.Fatal(err)
	}
	call := withAdmin(withPolicy(func(context.Context, *agentv1.Request) *agentv1.Response { return &agentv1.Response{} }, store, func() string { return "1000" }, nil, nil, nil, nil), a)
	ctx := context.Background()
	before := call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_SNAPSHOT}).PolicyRevision
	set := func(document string) *agentv1.Response {
		return call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_SET_POLICY, Policy: []byte(document)})
	}
	if r := set(`{"keyboardLayout":{"value":"fr","imposed":true}}`); r.Error != "" || r.PolicyRevision == before {
		t.Fatalf("policy: %q, revision %q", r.Error, r.PolicyRevision)
	}
	for name, document := range map[string]string{
		"unknown":    `{"unknown":true}`,
		"not a JSON": `{`,
		"computer":   `{"publicName":{"value":"PC-1"}}`,
	} {
		if r := set(document); r.Error == "" {
			t.Errorf("%s policy of the person accepted", name)
		}
	}
	r := call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_POLICY})
	var effective policy.Policy
	if err := json.Unmarshal(r.Policy, &effective); err != nil || effective.KeyboardLayout == nil || effective.KeyboardLayout.Value != "fr" {
		t.Fatalf("effective %s: %v", r.Policy, err)
	}
	// The configuration of the computer, apart.
	revision := r.PolicyRevision
	if r := call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_SET_COMPUTER, Computer: []byte(`{"publicName":{"value":"PC-1","imposed":true}}`)}); r.Error != "" || r.PolicyRevision == revision {
		t.Fatalf("computer: %q, revision %q", r.Error, r.PolicyRevision)
	}
	if r := call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_SET_COMPUTER, Computer: []byte(`{"keyboardLayout":{"value":"fr"}}`)}); r.Error == "" {
		t.Fatal("a setting of a person in the configuration of the computer accepted")
	}
	setComputer := func(document string) string {
		return call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_SET_COMPUTER, Computer: []byte(document)}).Error
	}
	if err := setComputer(`{"publicName":{"value":"PC-1","imposed":true},"inventoryNumber":{"value":"INV-1"}}`); err != "" {
		t.Fatal(err)
	}
	if err := setComputer(`{"publicName":{"value":"PC-1","imposed":true},"inventoryNumber":{"value":"INV-2","imposed":true}}`); err != "" {
		t.Fatal(err)
	}
	// Without a MDM, the administrator changes then lifts what it imposed.
	for _, document := range []string{
		`{"publicName":{"value":"PC-1","imposed":true},"inventoryNumber":{"value":"INV-3","imposed":true}}`,
		`{"publicName":{"value":"PC-1","imposed":true},"inventoryNumber":{"value":"INV-2"}}`,
		`{"publicName":{"value":"PC-1","imposed":true}}`,
	} {
		if err := setComputer(document); err != "" {
			t.Fatalf("administrator could not change the imposed inventory number: %s: %s", document, err)
		}
	}
	if store.Computer().InventoryNumber != nil {
		t.Fatal("inventory number not lifted")
	}
	// And that of the organisation, apart too.
	if r := call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_SET_ORGANIZATION, Organization: []byte(`{"name":"Atelier"}`)}); r.Error != "" {
		t.Fatalf("organisation: %q", r.Error)
	}
	if r := call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_SET_POLICY, Policy: []byte(`{"organization":{"name":"Autre"}}`)}); r.Error == "" {
		t.Fatal("the organisation in the policy of a person accepted")
	}
	var computer policy.Computer
	if r := call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_POLICY}); json.Unmarshal(r.Computer, &computer) != nil || !computer.PublicNameImposed() || bytes.Contains(r.Policy, []byte("PC-1")) || !bytes.Contains(r.Organization, []byte("Atelier")) {
		t.Fatalf("computer %s, organisation %s, policy %s", r.Computer, r.Organization, r.Policy)
	}
	// With a code, closed: no change passes.
	if r := call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_SET_ADMIN_CODE, AdminCode: "une phrase assez longue"}); r.Error != "" {
		t.Fatal(r.Error)
	}
	call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_ADMIN_LOCK})
	if r := set(`{}`); r.Error == "" {
		t.Fatal("change passed with the mode closed")
	}
	if e := store.Effective("1000"); e.KeyboardLayout == nil {
		t.Fatal("policy removed with the mode closed")
	}
	if r := call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_SET_COMPUTER}); r.Error == "" || !store.Computer().PublicNameImposed() {
		t.Fatal("configuration of the computer changed with the mode closed")
	}
	if r := call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_SET_ORGANIZATION}); r.Error == "" || store.Organization().Name != "Atelier" {
		t.Fatal("configuration of the organisation changed with the mode closed")
	}
}

// A picture of the policy, added through the API then read back by parts;
// adding one is reserved to the administrator mode when it has a code.
func TestPolicyFileThroughTheAPI(t *testing.T) {
	dir := t.TempDir()
	store, err := policystore.Open(filepath.Join(dir, "policy"))
	if err != nil {
		t.Fatal(err)
	}
	a, err := admin.Open(filepath.Join(dir, "admin.json"))
	if err != nil {
		t.Fatal(err)
	}
	call := withAdmin(withPolicy(func(context.Context, *agentv1.Request) *agentv1.Response { return &agentv1.Response{} }, store, func() string { return "1000" }, nil, nil, nil, nil), a)
	ctx := context.Background()
	picture := []byte("a picture of the organisation")
	sum := sha256.Sum256(picture)
	print := hex.EncodeToString(sum[:])
	if r := call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_PUT_POLICY_FILE, PolicyFile: print, PolicyFileSize: uint64(len(picture)), PolicyFileData: picture}); r.Error != "" {
		t.Fatal(r.Error)
	}
	if r := call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_SET_ORGANIZATION, Organization: []byte(`{"background":"sha256:` + print + `"}`)}); r.Error != "" {
		t.Fatal(r.Error)
	}
	if r := call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_POLICY_FILE, PolicyFile: print}); r.Error != "" || !bytes.Equal(r.PolicyFileData, picture) || r.PolicyFileSize != uint64(len(picture)) {
		t.Fatalf("read %q %q", r.Error, r.PolicyFileData)
	}
	if !reserved(&agentv1.Request{Action: agentv1.Action_ACTION_PUT_POLICY_FILE}) || reserved(&agentv1.Request{Action: agentv1.Action_ACTION_POLICY_FILE}) {
		t.Fatal("reserved functions")
	}
}
