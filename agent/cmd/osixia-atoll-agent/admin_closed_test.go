package main

import (
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/osixia/atoll/agent/internal/admin"
	"github.com/osixia/atoll/agent/internal/policystore"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"github.com/osixia/atoll/contracts/policy"
)

// localAdministration false in the document of the MDM (ARCHITECTURE.md
// 12.10): the mode open ends, does not open again, every reserved function
// is refused, whether a code is set or not, and kept so after a restart;
// allowed again by the MDM, the mode opens by the code, never by itself.
func TestAdministrationClosedByMDM(t *testing.T) {
	const code = "une phrase assez longue"
	dir := t.TempDir()
	open := func() *policystore.Store {
		store, err := policystore.Open(filepath.Join(dir, "policy"))
		if err != nil {
			t.Fatal(err)
		}
		return store
	}
	store := open()
	a, err := admin.Open(filepath.Join(dir, "admin.json"))
	if err != nil {
		t.Fatal(err)
	}
	a.CloseWhen(func() bool { return store.AdministrationClosed() })
	call := withAdmin(func(context.Context, *agentv1.Request) *agentv1.Response { return &agentv1.Response{} }, a)
	ctx := context.Background()
	ask := func(r *agentv1.Request) *agentv1.Response { return call(ctx, r) }
	anchor := policy.MDMAnchor{Authorities: testOrg.Authorities(), Computer: "poste-01"}
	install := func(revision uint64, c policy.Computer, locks map[string]policy.Lock) error {
		document, _ := json.Marshal(c)
		raw, err := policy.SignMDM(policy.MDMDocument{Computer: anchor.Computer, Kind: policy.MDMComputer, Revision: revision, Locks: locks, Document: document}, testMDMKey)
		if err != nil {
			return err
		}
		_, err = store.InstallMDM(anchor, [][]byte{raw}, nil, time.Now())
		return err
	}
	closed := policy.Computer{LocalAdministration: &policy.Setting[bool]{}}
	all := map[string]policy.Lock{"localAdministration": policy.LockAll}

	// Never by the administrator, nor by a lock that they could lift.
	if _, err := store.SetComputer(closed); !errors.Is(err, policy.ErrOnlyByMDM) || store.AdministrationClosed() {
		t.Fatalf("closed by the administrator: %v", err)
	}
	if _, err := store.ImportComputer(closed); err != nil || store.AdministrationClosed() {
		t.Fatalf("closed by an import: %v", err)
	}
	for _, locks := range []map[string]policy.Lock{nil, {"localAdministration": policy.LockPerson}} {
		if err := install(1, closed, locks); err == nil {
			t.Fatalf("accepted with the locks %v", locks)
		}
	}

	if err := install(1, closed, all); err != nil {
		t.Fatal(err)
	}
	// Without a code, the mode open to all until then.
	add := &agentv1.Request{Action: agentv1.Action_ACTION_ADD_CATALOG}
	if r := ask(add); r.Error != admin.ErrClosed.Error() || !r.Admin.Closed || r.Admin.Open {
		t.Fatalf("without a code: %q %v", r.Error, r.Admin)
	}
	if r := ask(&agentv1.Request{Action: agentv1.Action_ACTION_SET_ADMIN_CODE, AdminCode: code}); r.Error != admin.ErrClosed.Error() || r.Admin.Protected {
		t.Fatalf("a code set: %q %v", r.Error, r.Admin)
	}
	if err := install(2, policy.Computer{}, nil); err != nil {
		t.Fatal(err)
	}
	if r := ask(&agentv1.Request{Action: agentv1.Action_ACTION_SET_ADMIN_CODE, AdminCode: code}); r.Error != "" || !r.Admin.Open || r.Admin.Closed {
		t.Fatalf("allowed again: %q %v", r.Error, r.Admin)
	}

	// The mode open ends.
	if err := install(3, closed, all); err != nil {
		t.Fatal(err)
	}
	if a.Allowed() || byAdminCode(a)() {
		t.Fatal("the mode stays open")
	}
	if r := ask(&agentv1.Request{Action: agentv1.Action_ACTION_ADMIN_UNLOCK, AdminCode: code}); r.Error != admin.ErrClosed.Error() || r.Admin.Open || !r.Admin.Protected {
		t.Fatalf("opened by the code: %q %v", r.Error, r.Admin)
	}
	for number := range agentv1.Action_name {
		r := &agentv1.Request{Action: agentv1.Action(number), Enabled: true, Environment: "ordinateur", Id: string(policy.LendAlways)}
		if reserved(r) {
			if got := ask(r); got.Error != admin.ErrClosed.Error() {
				t.Errorf("%v: %q", r.Action, got.Error)
			}
		}
	}
	// Kept after a restart, checked from the signed document.
	store = open()
	if !store.AdministrationClosed() || a.Allowed() {
		t.Fatal("open after a restart")
	}
	// What the administrator gives changes nothing.
	if _, err := store.SetComputer(policy.Computer{LocalAdministration: &policy.Setting[bool]{Value: true}}); err == nil || !store.AdministrationClosed() {
		t.Fatalf("lifted here: %v", err)
	}

	// Allowed again: by the code, never the mode of before.
	if err := install(4, policy.Computer{}, nil); err != nil {
		t.Fatal(err)
	}
	if a.Allowed() {
		t.Fatal("the mode of before came back")
	}
	if r := ask(&agentv1.Request{Action: agentv1.Action_ACTION_ADMIN_UNLOCK, AdminCode: code}); r.Error != "" || !r.Admin.Open {
		t.Fatalf("not opened: %q", r.Error)
	}
}

// The administration closed, the administrator code lets nobody in, not
// even tried; the activation code still does.
func TestAdmitWithAdministrationClosed(t *testing.T) {
	a, _, _ := testAdmissions(t)
	a.adminClosed = func() bool { return true }
	a.checkAdmin = func(string) error { t.Error("the code tried"); return nil }
	if err := a.Admit("code administrateur"); !errors.Is(err, errAdmissionClosed) || a.isAdmitted("p1") {
		t.Fatalf("by the administrator code: %v", err)
	}
	code, err := a.NewCodeFor("p1")
	if err != nil {
		t.Fatal(err)
	}
	if err := a.Admit(code); err != nil || !a.isAdmitted("p1") {
		t.Fatalf("by the activation code: %v", err)
	}
}

// A renewal asked for empties an islet, as a reset: reserved like it. An
// update, or a renewal the policy imposes, is not.
func TestRenewalReserved(t *testing.T) {
	for _, c := range []struct{ renew, automatic, reserved bool }{{false, false, false}, {true, false, true}, {true, true, false}} {
		if got := reserved(&agentv1.Request{Action: agentv1.Action_ACTION_UPDATE_ISLET, IsletRenew: c.renew, IsletRenewAutomatic: c.automatic}); got != c.reserved {
			t.Errorf("%+v: %v", c, got)
		}
	}
}
