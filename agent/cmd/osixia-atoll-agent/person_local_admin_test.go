package main

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/osixia/atoll/agent/internal/admin"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
)

// An administrator who reviewed a model may have lost the right to add
// people before confirming it. Both handlers must check again on each call.
func TestLocalPersonCreationAfterAdminLock(t *testing.T) {
	tr, duplicate := duplicateComputer(t)
	a, err := admin.Open(filepath.Join(t.TempDir(), "admin.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := a.ChangeCode("", "une phrase assez longue", true); err != nil {
		t.Fatal(err)
	}
	var transfers int
	transfer := func(_ context.Context, r *agentv1.Request) *agentv1.Response {
		if r.Action == agentv1.Action_ACTION_IMPORT_POLICY {
			transfers++
		}
		return &agentv1.Response{}
	}
	call := withPersons(withAdmin(transfer, a), tr.people, personsActions{iso: true, allowed: a.Allowed})
	file := &agentv1.UsbFile{BusId: "usb", Path: "model"}
	preview := &agentv1.Request{Action: agentv1.Action_ACTION_IMPORT_POLICY, UsbFile: file}
	if r := call(t.Context(), preview); r.Error != "" || !r.Admin.Open || transfers != 1 {
		t.Fatalf("preview: %v", r)
	}
	if r := call(t.Context(), &agentv1.Request{Action: agentv1.Action_ACTION_ADMIN_LOCK}); r.Error != "" || r.Admin.Open {
		t.Fatalf("lock: %v", r)
	}
	count := len(tr.people.List())
	for name, req := range map[string]*agentv1.Request{
		"blank":     {Action: agentv1.Action_ACTION_ADD_PERSON, PersonName: "Exemple"},
		"duplicate": duplicate,
		"import":    {Action: agentv1.Action_ACTION_IMPORT_POLICY, UsbFile: file, Transfer: &agentv1.TransferSelection{Apply: true}},
	} {
		r := call(t.Context(), req)
		if r.Error != errReserved.Error() || r.PersonAdded != "" || len(tr.people.List()) != count || transfers != 1 {
			t.Fatalf("%s after lock: %v, %d transfers", name, r, transfers)
		}
	}
}
