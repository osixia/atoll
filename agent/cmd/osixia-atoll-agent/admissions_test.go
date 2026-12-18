package main

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
)

func testAdmissions(t *testing.T) (*admissions, *bool, string) {
	path := filepath.Join(t.TempDir(), "admissions.json")
	protected := true
	a, err := openAdmissions(path, func() string { return "p1" }, func() bool { return protected }, func(code string) error {
		if code == "code administrateur" {
			return nil
		}
		return errors.New("wrong")
	})
	if err != nil {
		t.Fatal(err)
	}
	a.newCode = func() (string, error) { return strings.Repeat("7", recoveryLength), nil }
	return a, &protected, path
}

// On a computer with a code of the administrator, a person starts only with
// it, or with their activation code, once; the state is kept.
func TestAdmissions(t *testing.T) {
	a, protected, path := testAdmissions(t)
	if !a.Required() {
		t.Fatal("not required with a code of the administrator")
	}
	if err := a.Admit(""); !errors.Is(err, errAdmissionCode) {
		t.Fatalf("no code: %v", err)
	}
	if err := a.Admit("mauvais"); !errors.Is(err, errAdmissionWrong) {
		t.Fatalf("wrong administrator code: %v", err)
	}
	code, err := a.NewCodeFor("p1")
	if err != nil {
		t.Fatal(err)
	}
	if !a.State().CodePending {
		t.Fatal("code not pending")
	}
	if err := a.Admit(strings.Repeat("6", recoveryLength)); !errors.Is(err, errAdmissionWrong) {
		t.Fatalf("wrong activation code: %v", err)
	}
	// Typed with spaces and small letters, as the recovery code.
	if err := a.Admit(strings.ToLower(code[:4]) + " " + code[4:]); err != nil {
		t.Fatal(err)
	}
	if a.Required() || a.State().CodePending {
		t.Fatalf("after: %v", a.State())
	}
	if _, err := a.NewCodeFor("p1"); err == nil {
		t.Fatal("code drawn for a person admitted")
	}
	again, err := openAdmissions(path, func() string { return "p1" }, func() bool { return *protected }, nil)
	if err != nil || again.Required() {
		t.Fatalf("not kept: %v", err)
	}
	// Another person, on the same file, is not.
	other, err := openAdmissions(path, func() string { return "p2" }, func() bool { return true }, nil)
	if err != nil || !other.Required() {
		t.Fatalf("other person: %v", err)
	}
}

func TestAdmissionsAdministratorCode(t *testing.T) {
	a, _, _ := testAdmissions(t)
	if err := a.Admit("code administrateur"); err != nil || a.Required() {
		t.Fatalf("administrator code: %v", err)
	}
}

// Without code of the administrator, nothing is asked.
func TestAdmissionsFree(t *testing.T) {
	a, protected, _ := testAdmissions(t)
	*protected = false
	if a.Required() {
		t.Fatal("required without code")
	}
	if err := a.Admit(""); err != nil {
		t.Fatal(err)
	}
	*protected = true
	if a.Required() {
		t.Fatal("locked out once a code is set")
	}
}

// Too many wrong activation codes wait, as the secrets.
func TestAdmissionsWait(t *testing.T) {
	a, _, _ := testAdmissions(t)
	now := time.Unix(1_800_000_000, 0)
	a.now = func() time.Time { return now }
	if _, err := a.NewCodeFor("p1"); err != nil {
		t.Fatal(err)
	}
	wrong := strings.Repeat("6", recoveryLength)
	for range vaultFreeTries {
		if err := a.Admit(wrong); !errors.Is(err, errAdmissionWrong) {
			t.Fatal(err)
		}
	}
	if err := a.Admit(strings.Repeat("7", recoveryLength)); !errors.Is(err, errVaultWait) {
		t.Fatalf("no wait: %v", err)
	}
	now = now.Add(vaultFirstWait)
	if err := a.Admit(strings.Repeat("7", recoveryLength)); err != nil {
		t.Fatal(err)
	}
}

// The API: the new code reserved, the state in every response, the codes
// never passed on; changed told once let in.
func TestWithAdmissions(t *testing.T) {
	a, _, _ := testAdmissions(t)
	open, changes := false, 0
	var seen []*agentv1.Request
	call := withVaultLock(withAdmissions(func(_ context.Context, r *agentv1.Request) *agentv1.Response {
		seen = append(seen, r)
		return &agentv1.Response{}
	}, a, func() bool { return open }, func() { changes++ }), a.Required, a.Required)
	ctx := context.Background()
	if r := call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_NEW_ACTIVATION_CODE}); r.Error != errReserved.Error() || r.ActivationCode != "" {
		t.Fatalf("code drawn outside the administrator mode: %v", r)
	}
	if r := call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_CREATE_VAULT}); r.Error != errAdmissionCode.Error() {
		t.Fatalf("vault made before admission: %v", r)
	}
	if r := call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_ADD_ISLET}); r.Error != errAdmissionCode.Error() {
		t.Fatalf("islet added before admission: %v", r)
	}
	open = true
	if r := call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_NEW_ACTIVATION_CODE}); r.Error != errPersonUnknown.Error() || r.ActivationCode != "" {
		t.Fatalf("code drawn for no one: %v", r)
	}
	r := call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_NEW_ACTIVATION_CODE, PersonId: "p1"})
	if len(r.ActivationCode) != recoveryLength || !r.Admission.CodePending {
		t.Fatalf("new code: %v", r)
	}
	r = call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_ADMIT, AdmissionCode: r.ActivationCode})
	if r.Error != "" || !r.Admission.Admitted || changes != 1 {
		t.Fatalf("admit: %v, %d changes", r, changes)
	}
	for _, request := range seen {
		if request.AdmissionCode != "" {
			t.Fatalf("code passed on: %v", request)
		}
	}
}

// The activation codes set for a person: an identifier and a print checked,
// the person no longer let in until it is typed, a fresh code never for a
// person let in.
func TestSetActivation(t *testing.T) {
	a, _, _ := testAdmissions(t)
	if _, err := a.NewCodeFor("P/1"); !errors.Is(err, errPersonUnknown) {
		t.Fatalf("code for an invalid person: %v", err)
	}
	if err := a.SetActivationPrint("p1", []byte("short")); !errors.Is(err, errPersonUnknown) {
		t.Fatalf("invalid print: %v", err)
	}
	if err := a.SetActivation("p1", "not a code"); !errors.Is(err, errAdmissionWrong) {
		t.Fatalf("invalid code: %v", err)
	}
	if err := a.Grant("p1"); err != nil || a.Required() {
		t.Fatalf("grant: %v", err)
	}
	if _, err := a.NewCodeFor("p1"); err == nil || a.Required() {
		t.Fatalf("fresh code for a person let in: %v", err)
	}
	code := strings.Repeat("5", recoveryLength)
	if err := a.SetActivation("p1", strings.ToLower(code[:4])+"-"+code[4:]); err != nil || !a.Required() || !a.State().CodePending {
		t.Fatalf("activation set: %v, %v", err, a.State())
	}
	if err := a.Admit(code); err != nil || a.Required() {
		t.Fatalf("admit with the code set: %v", err)
	}
}
