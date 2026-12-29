package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/osixia/atoll/agent/internal/holders"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
)

func TestWithHolders(t *testing.T) {
	h, err := holders.Open(filepath.Join(t.TempDir(), "holders.json"), holders.Session, pendingApplier{}, func(holders.Function) holders.Abilities {
		return holders.Abilities{WhyNotVM: "Ce réglage n’est pas encore disponible."}
	}, map[holders.Function]holders.Holder{holders.Network: holders.VM})
	if err != nil {
		t.Fatal(err)
	}
	var asked []agentv1.Action
	call := withHolders(func(_ context.Context, r *agentv1.Request) *agentv1.Response {
		asked = append(asked, r.Action)
		return &agentv1.Response{}
	}, h, &abilities{}, nil, func() {}, nil)
	ctx := context.Background()

	response := call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_SNAPSHOT})
	if len(response.Holdings) != len(holders.Functions) || response.Error != "" {
		t.Fatalf("snapshot: %v", response)
	}
	for _, item := range response.Holdings {
		want := agentv1.Holder_HOLDER_COMPUTER
		if item.Function == agentv1.HeldFunction_HELD_FUNCTION_NETWORK {
			want = agentv1.Holder_HOLDER_VM
		}
		if item.Holder != want || item.Function == agentv1.HeldFunction_HELD_FUNCTION_UNSPECIFIED {
			t.Fatalf("holding %v", item)
		}
	}

	// Outside the session, or not written yet: refused, nothing changes.
	response = call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_HOLDER_TRY, ProtectionGroup: agentv1.ProtectionGroup_PROTECTION_GROUP_NETWORK, Holder: agentv1.Holder_HOLDER_VM})
	if response.Error == "" {
		t.Fatal("trial accepted")
	}
	response = call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_HOLDER_TRY, ProtectionGroup: agentv1.ProtectionGroup(99), Holder: agentv1.Holder_HOLDER_VM})
	if response.Error != holders.ErrUnknown.Error() {
		t.Fatalf("unknown group: %q", response.Error)
	}
	response = call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_HOLDER_CLAIM_SESSION})
	if response.Error == "" {
		t.Fatal("session claimed without a calling process")
	}
	response = call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_HOLDER_LEAVE_SESSION})
	if response.Error == "" {
		t.Fatal("session left without a calling process")
	}
	// The actions of the holders reach the rest of the API as a snapshot.
	for _, a := range asked {
		if a != agentv1.Action_ACTION_SNAPSHOT {
			t.Fatalf("passed on %v", a)
		}
	}
	for f := range functionNames {
		if got, ok := heldFunction(functionNames[f]); !ok || got != f {
			t.Fatalf("function %s", f)
		}
	}
}

// Who holds each function is the computer's: changed by its administrator
// alone, both ways; confirming a trial started so is not reserved.
func TestHolderChangesReserved(t *testing.T) {
	if !reserved(&agentv1.Request{Action: agentv1.Action_ACTION_HOLDER_GIVE_BACK}) ||
		!reserved(&agentv1.Request{Action: agentv1.Action_ACTION_HOLDER_TRY, Holder: agentv1.Holder_HOLDER_COMPUTER}) ||
		!reserved(&agentv1.Request{Action: agentv1.Action_ACTION_HOLDER_TRY, Holder: agentv1.Holder_HOLDER_VM}) ||
		reserved(&agentv1.Request{Action: agentv1.Action_ACTION_HOLDER_CONFIRM}) {
		t.Fatal("reserved")
	}
}

type failing struct{}

func (failing) Apply(context.Context, holders.Function, holders.Holder) error {
	return errors.New("La protection n’a pas démarré à temps.")
}

// The interface sees a change under way, then why it failed.
func TestHoldingsTellChangingAndFailure(t *testing.T) {
	h, err := holders.Open(filepath.Join(t.TempDir(), "holders.json"), holders.Session, failing{}, func(holders.Function) holders.Abilities {
		return holders.Abilities{VM: true, Computer: true}
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	h.SetSession(context.Background(), true)
	apply, err := h.Start(holders.Network, holders.VM)
	if err != nil {
		t.Fatal(err)
	}
	if got := holdings(h)[0]; got.Function != agentv1.HeldFunction_HELD_FUNCTION_NETWORK || !got.Changing {
		t.Fatalf("not changing: %v", got)
	}
	_ = apply(context.Background())
	if got := holdings(h)[0]; got.Changing || got.Failure == "" {
		t.Fatalf("failure not told: %v", got)
	}
}

func TestImageValidCachedUntilChanged(t *testing.T) {
	dir := t.TempDir()
	write := func(name, content string) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	sum := func(s string) string { h := sha256.Sum256([]byte(s)); return hex.EncodeToString(h[:]) }
	write("vmlinuz", "kernel")
	write("initramfs.cpio", "initramfs")
	write("SHA256SUMS", sum("kernel")+"  vmlinuz\n"+sum("initramfs")+"  initramfs.cpio\n")
	a := &abilities{}
	if !a.imageValid(dir) {
		t.Fatal("valid image refused")
	}
	// Changed, its fingerprint no longer matches: checked again.
	write("vmlinuz", "another kernel, longer")
	if a.imageValid(dir) {
		t.Fatal("changed image still valid")
	}
	if a.imageValid("") {
		t.Fatal("no image accepted")
	}
}

func TestPartialGiveBackReportsBusy(t *testing.T) {
	h, err := holders.Open(filepath.Join(t.TempDir(), "holders.json"), holders.Session, pendingApplier{}, func(holders.Function) holders.Abilities { return holders.Abilities{Computer: true} }, map[holders.Function]holders.Holder{holders.USB: holders.VM})
	if err != nil {
		t.Fatal(err)
	}
	call := withHolders(func(context.Context, *agentv1.Request) *agentv1.Response { return &agentv1.Response{} }, h, &abilities{}, nil, func() {}, nil)
	result := call(t.Context(), &agentv1.Request{Action: agentv1.Action_ACTION_HOLDER_GIVE_BACK})
	if result.Error == "" || result.ErrorCode != agentv1.ErrorCode_ERROR_CODE_BUSY {
		t.Fatalf("partial recovery: %v", result)
	}
}

// Promised to its VM, the USB comes back whole only without a session, or
// once it is no longer to go there.
func TestUSBFreed(t *testing.T) {
	for _, c := range []struct {
		open   bool
		holder holders.Holder
		kept   bool
		want   bool
	}{
		{true, holders.VM, true, false},
		{true, holders.Computer, true, false},
		{true, holders.Computer, false, true},
		{false, holders.Computer, false, true},
		// Closed, the VM not stopped: still its own.
		{false, holders.VM, false, false},
	} {
		if got := usbFreed(c.open, c.holder, c.kept); got != c.want {
			t.Errorf("%+v: %v", c, got)
		}
	}
}
