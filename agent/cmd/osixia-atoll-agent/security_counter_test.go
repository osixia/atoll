package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/osixia/atoll/agent/internal/admin"
	"github.com/osixia/atoll/agent/internal/recoverykey"
	vaultv1 "github.com/osixia/atoll/agent/internal/vaultproto/v1"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
)

func TestISOAdministratorGeneration(t *testing.T) {
	path := filepath.Join(t.TempDir(), "admin.json")
	c := &fakeCounter{}
	open := func() (*admin.Admin, error) {
		return openAdministrator(path, true, &lockoutSealer{}, func(device bool) (admin.Counter, error) {
			if !device {
				t.Fatal("missing TPM")
			}
			return c, nil
		})
	}
	a, err := open()
	if err != nil || !a.Allowed() || c.value == 0 {
		t.Fatalf("fresh boot: %v", err)
	}
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := a.SetCode("code pour essai"); err != nil {
		t.Fatal(err)
	}
	current, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	a, err = open()
	if err != nil || a.Allowed() || a.CheckGeneration() != nil {
		t.Fatalf("protected restart: %v", err)
	}
	n := c.value
	for _, fail := range []error{nil, os.ErrPermission} {
		a, err = openAdministrator(path, true, nil, func(bool) (admin.Counter, error) { return nil, fail })
		if err == nil || a.Allowed() || a.CheckGeneration() == nil {
			t.Fatalf("lost TPM: %v", err)
		}
		if fail == nil && !errors.Is(err, admin.ErrCounterMissing) || fail != nil && !errors.Is(err, fail) {
			t.Fatalf("cause: %v", err)
		}
	}
	c.fail = os.ErrPermission
	a, err = open()
	if !errors.Is(err, c.fail) || a.Allowed() || a.CheckGeneration() == nil {
		t.Fatalf("counter unavailable: %v", err)
	}
	c.fail = nil
	if data, e := os.ReadFile(path); e != nil || string(data) != string(current) || c.value != n {
		t.Fatal("state rewritten on failure")
	}
	if err := os.WriteFile(path, before, 0600); err != nil {
		t.Fatal(err)
	}
	a, err = open()
	if !errors.Is(err, admin.ErrRollback) || a.Allowed() || a.CheckGeneration() == nil {
		t.Fatalf("restored disk: %v", err)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	a, err = openAdministrator(path, true, nil, func(bool) (admin.Counter, error) { return nil, nil })
	if !errors.Is(err, admin.ErrCounterMissing) || a.Allowed() || a.CheckGeneration() == nil {
		t.Fatalf("missing TPM and file: %v", err)
	}
	if err := os.Remove(path + ".initialized"); err != nil {
		t.Fatal(err)
	}
	a, err = open()
	if !errors.Is(err, admin.ErrRollback) || a.Allowed() || a.CheckGeneration() == nil || c.value != n {
		t.Fatalf("state missing: %v", err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("file recreated")
	}
}

func TestAdministratorOtherInstallations(t *testing.T) {
	for _, iso := range []bool{false, true} {
		path := filepath.Join(t.TempDir(), "admin.json")
		a, err := openAdministrator(path, iso, nil, func(bool) (admin.Counter, error) {
			if !iso {
				t.Fatal("added session used the security counter")
			}
			return nil, nil
		})
		if err != nil || !a.Allowed() || a.CheckGeneration() != nil {
			t.Fatalf("uncounted: %v", err)
		}
		c := &fakeCounter{}
		a, err = openAdministrator(path, true, &lockoutSealer{}, func(bool) (admin.Counter, error) { return c, nil })
		if !errors.Is(err, admin.ErrUncounted) || a.Allowed() || c.value != 0 || a.CheckGeneration() == nil {
			t.Fatalf("previous uncounted format: %v", err)
		}
	}
}

func TestSecurityCounterGuardsAccess(t *testing.T) {
	c := &fakeCounter{}
	a, err := admin.OpenCounted(filepath.Join(t.TempDir(), "admin.json"), c, nil)
	if err != nil {
		t.Fatal(err)
	}
	v, _, calls := testVaults(t)
	v.admin = a
	ctx := t.Context()
	c.fail = os.ErrClosed
	for _, op := range []vaultv1.Operation{vaultv1.Operation_OPERATION_OPEN, vaultv1.Operation_OPERATION_CREATE, vaultv1.Operation_OPERATION_RECOVER, vaultv1.Operation_OPERATION_RESUME} {
		if err := v.do(ctx, op, "right secret"); err != admin.ErrUnavailable || *calls != 0 {
			t.Fatalf("%v: %v", op, err)
		}
	}
	requests := 0
	call := withAdmin(func(_ context.Context, r *agentv1.Request) *agentv1.Response {
		if r.Action != agentv1.Action_ACTION_SNAPSHOT {
			requests++
		}
		return &agentv1.Response{}
	}, a)
	request := &agentv1.Request{Action: agentv1.Action_ACTION_REMOVE_PERSON}
	if call(ctx, request).Error == "" || requests != 0 {
		t.Fatal("reserved action reached handler")
	}
	c.fail = nil
	if err := v.Open(ctx, "right secret"); err != nil {
		t.Fatal(err)
	}
	if call(ctx, request).Error != "" || requests != 1 {
		t.Fatal("transient read error did not clear")
	}
	c.value++
	if err := v.Open(ctx, "right secret"); err != admin.ErrUnavailable || a.Allowed() {
		t.Fatalf("counter advanced: %v", err)
	}
	if err := v.do(ctx, vaultv1.Operation_OPERATION_CLOSE, ""); err != nil {
		t.Fatalf("close blocked: %v", err)
	}
	v.call = func(_ context.Context, r *vaultv1.Request) (*vaultv1.Response, error) {
		if r.Operation != vaultv1.Operation_OPERATION_STATE {
			t.Fatal("export reached protected service")
		}
		return &vaultv1.Response{Exists: true, Outcome: vaultv1.Outcome_OUTCOME_DONE}, nil
	}
	tr := &policyTransfer{person: v.person, vaults: v}
	if _, _, err := tr.sourceSpace(ctx, "p1", recoverykey.Keys{}); err != admin.ErrUnavailable {
		t.Fatalf("export: %v", err)
	}
}
