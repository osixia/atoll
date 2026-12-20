package main

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/osixia/atoll/agent/internal/btvm"
	"github.com/osixia/atoll/agent/internal/builtin"
	"github.com/osixia/atoll/agent/internal/retained"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
)

func TestFirstKeyboardOncePerBoot(t *testing.T) {
	dir := t.TempDir()
	if !claimFirstKeyboard(dir) {
		t.Fatal("first agent did not reserve the exception")
	}
	// A restart before the first input, then another after opening.
	if claimFirstKeyboard(dir) || claimFirstKeyboard(dir) {
		t.Fatal("another agent obtained the exception on the same boot")
	}
	if claimFirstKeyboard(filepath.Join(dir, "missing")) {
		t.Fatal("admitted without a marker")
	}
	if !claimFirstKeyboard(t.TempDir()) {
		t.Fatal("new boot did not restore the exception")
	}
}

// Used before the space opens, nothing is retained; after, for the person
// open, a Bluetooth one only where the computer allows it. At the start, a
// retained keyboard is recognized. Each person sees and forgets their own.
func TestRetaining(t *testing.T) {
	old := builtin.Root
	t.Cleanup(func() { builtin.Root = old })
	builtin.Root = t.TempDir() // no keyboard of its own
	store := retained.Open(filepath.Join(t.TempDir(), "retained.json"))
	who, open, usb, bluetooth := "alice", false, true, false
	retaining(store, func() string { return who }, func() bool { return open }, func() bool { return usb }, func() bool { return bluetooth }, nil)
	const kbd, other = "046d:c31c:A1", "046d:c31c:B2"
	if usbBootAdmit(kbd) {
		t.Fatal("unknown keyboard treated as retained")
	}
	// No keyboard of its own: the USB VM runs before the opening, even
	// forbidden by the computer.
	usb = false
	if !usbWanted() {
		t.Fatal("the USB VM waits without other keyboard")
	}
	usb = true
	usbUsed(kbd, "K120", true)
	if store.Has(retained.USB, kbd) {
		t.Fatal("retained before the opening")
	}
	open = true
	usbUsed(other, "Mouse", false)
	if usbBootAdmit(other) {
		t.Fatal("retained mouse treated as keyboard")
	}
	if _, err := store.Forget(retained.USB, other, who); err != nil {
		t.Fatal(err)
	}
	usbUsed(kbd, "K120", true)
	btUsed("AA:BB:CC:DD:EE:01", "Souris", false)
	if !store.Has(retained.USB, kbd) || store.Has(retained.Bluetooth, "AA:BB:CC:DD:EE:01") {
		t.Fatal("retained as the policy says not")
	}
	if !usbBootAdmit(kbd) || usbBootAdmit(other) {
		t.Fatal("at the start, the retained alone")
	}
	// A keyboard of its own: before the opening, the USB VM runs for the
	// one retained alone, the Bluetooth VM for one retained by Bluetooth.
	builtin.Root = t.TempDir()
	for path, data := range map[string]string{"input5/id/bustype": "0011", "input5/capabilities/key": "fffffffffffffffe"} {
		p := filepath.Join(builtin.Root, path)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(data), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	open = false
	if !usbWanted() || bluetoothBefore(store, func() bool { return open }) {
		t.Fatal("before the opening, with a USB keyboard retained")
	}
	// The computer forbids the USB VM before the opening: it waits, a
	// keyboard of its own being there.
	usb = false
	if usbWanted() {
		t.Fatal("the USB VM runs before the opening, forbidden")
	}
	usb = true
	empty := retained.Open(filepath.Join(t.TempDir(), "none.json"))
	retaining(empty, func() string { return who }, func() bool { return open }, func() bool { return usb }, func() bool { return bluetooth }, nil)
	if usbWanted() || usbBootAdmit(kbd) {
		t.Fatal("nothing retained, a keyboard of its own: the USB VM runs")
	}
	open = true
	if !usbWanted() {
		t.Fatal("open: the USB VM waits")
	}
	retaining(store, func() string { return who }, func() bool { return open }, func() bool { return usb }, func() bool { return bluetooth }, nil)
	call := withRetained(func(context.Context, *agentv1.Request) *agentv1.Response { return &agentv1.Response{} }, store,
		func() string { return who }, func() bool { return open }, func() *btvm.Manager { return nil })
	if got := call(context.Background(), &agentv1.Request{Action: agentv1.Action_ACTION_SNAPSHOT}).RetainedInputs; len(got) != 1 || got[0].Id != kbd || !got[0].Keyboard {
		t.Fatalf("shown: %v", got)
	}
	who = "bob"
	if got := call(context.Background(), &agentv1.Request{Action: agentv1.Action_ACTION_SNAPSHOT}).RetainedInputs; len(got) != 0 {
		t.Fatalf("those of another: %v", got)
	}
	usbUsed(kbd, "K120", true)
	if r := call(context.Background(), &agentv1.Request{Action: agentv1.Action_ACTION_FORGET_INPUT, Id: kbd}); r.Error != "" || !store.Has(retained.USB, kbd) {
		t.Fatalf("forgotten by bob alone: %q", r.Error)
	}
	who = "alice"
	if r := call(context.Background(), &agentv1.Request{Action: agentv1.Action_ACTION_FORGET_INPUT, Id: kbd}); r.Error != "" || store.Has(retained.USB, kbd) {
		t.Fatalf("forgotten by all: %q", r.Error)
	}
	// A Bluetooth mouse of alice alone: bob neither sees nor reaches it,
	// and nothing tells him whose it is.
	bluetooth = true
	const mouse = "AA:BB:CC:DD:EE:01"
	btUsed(mouse, "Souris", false)
	withBT := withRetained(func(context.Context, *agentv1.Request) *agentv1.Response {
		return &agentv1.Response{BluetoothVm: &agentv1.BluetoothVm{Devices: []*agentv1.BluetoothDevice{{Address: mouse}, {Address: "AA:BB:CC:DD:EE:09"}}}}
	}, store, func() string { return who }, func() bool { return open }, func() *btvm.Manager { return nil })
	if got := withBT(context.Background(), &agentv1.Request{Action: agentv1.Action_ACTION_SNAPSHOT}).BluetoothVm.Devices; len(got) != 2 {
		t.Fatalf("alice: %v", got)
	}
	who = "bob"
	if got := withBT(context.Background(), &agentv1.Request{Action: agentv1.Action_ACTION_SNAPSHOT}).BluetoothVm.Devices; len(got) != 1 || got[0].Address == mouse {
		t.Fatalf("bob sees that of alice: %v", got)
	}
	for _, a := range []agentv1.Action{agentv1.Action_ACTION_BLUETOOTH_FORGET, agentv1.Action_ACTION_BLUETOOTH_CONNECT} {
		if r := withBT(context.Background(), &agentv1.Request{Action: a, Id: mouse}); r.Error != "Périphérique Bluetooth introuvable." || !store.Has(retained.Bluetooth, mouse) {
			t.Fatalf("%v by bob: %q", a, r.Error)
		}
	}
	open = false
	if r := call(context.Background(), &agentv1.Request{Action: agentv1.Action_ACTION_FORGET_INPUT, Id: kbd}); r.Error == "" {
		t.Fatal("forgotten before the opening")
	}
}

// While the computer is locked, a USB keyboard the person locked retained
// passes at once; not one retained by another person only, nor a mouse,
// nor any once unlocked.
func TestLockAdmitting(t *testing.T) {
	store := retained.Open(filepath.Join(t.TempDir(), "retained.json"))
	const kbd, bobs, mouse = "046d:c31c:A1", "046d:c31c:B2", "046d:c52b:C3"
	for _, r := range []struct {
		id, person string
		keyboard   bool
	}{{kbd, "alice", true}, {bobs, "bob", true}, {mouse, "alice", false}} {
		if err := store.Retain(retained.USB, r.id, "K120", r.keyboard, r.person); err != nil {
			t.Fatal(err)
		}
	}
	who, locked := "alice", true
	lockAdmitting(store, func() string { return who }, func() bool { return locked })
	if !usbLockAdmit(kbd) || usbLockAdmit(bobs) || usbLockAdmit(mouse) || usbLockAdmit("046d:c31c:Z9") {
		t.Fatal("while locked, the keyboards of the person alone")
	}
	locked = false
	if usbLockAdmit(kbd) {
		t.Fatal("unlocked, a keyboard plugged in passes")
	}
	who, locked = "", true
	if usbLockAdmit(kbd) {
		t.Fatal("nobody open, a keyboard plugged in passes")
	}
}
