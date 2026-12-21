package main

import (
	"context"
	"testing"

	"github.com/osixia/atoll/agent/internal/usbvm"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
)

// Only parts of islet files may be read this way: this path gives bytes of a
// key to the interface unread, so that it must not reach anything else.
func TestReadIsletRefusals(t *testing.T) {
	islet := &agentv1.UsbFile{BusId: "1-1", Path: "sda1/travail.atoll"}
	for name, r := range map[string]*agentv1.Request{
		"no file":    {UsbLength: 1024},
		"other file": {UsbFile: &agentv1.UsbFile{BusId: "1-1", Path: "sda1/wg0.conf"}, UsbLength: 1024},
		"no length":  {UsbFile: islet},
		"too long":   {UsbFile: islet, UsbLength: maxIsletPart + 1},
	} {
		t.Run(name, func(t *testing.T) {
			if response := readIslet(&usbvm.Manager{}, r); response.Error == "" || len(response.UsbData) != 0 {
				t.Fatalf("%v", response)
			}
		})
	}
	if response := readIslet(nil, &agentv1.Request{UsbFile: islet, UsbLength: 1024}); response.Error == "" {
		t.Fatalf("%v", response)
	}
}

// A device goes only to an islet the agent drives, of the person opened:
// never by the account of the session to an islet it does not drive, whose
// QEMU any process of the session could pretend to be (ARCHITECTURE.md 11.1).
func TestUSBAttachOnlyToOwnManagedIslet(t *testing.T) {
	usb := &usbvm.Manager{}
	other := &managedIslet{owner: "p2"}
	other.ready.Store(true)
	starting := &managedIslet{owner: "p1"}
	managed := &managedIslets{domains: map[string]*managedIslet{"other": other, "starting": starting}}
	call := withUSB(func(context.Context, *agentv1.Request) *agentv1.Response { return &agentv1.Response{} },
		func() *usbvm.Manager { return usb }, func() storageFiles { return nil }, func(string) bool { return true },
		nil, managed, func() string { return "p1" }, newStationLock(nil, nil, nil))
	for environment, want := range map[string]string{"unmanaged": "Îlot inconnu.", "other": "Îlot inconnu.", "starting": "Démarrez d’abord cet îlot."} {
		r := call(t.Context(), &agentv1.Request{Action: agentv1.Action_ACTION_USB_ATTACH, Id: "1-2", Environment: environment})
		if r.Error != want {
			t.Fatalf("%s: %q", environment, r.Error)
		}
	}
	// Nothing held: nothing to take back, no error.
	if r := call(t.Context(), &agentv1.Request{Action: agentv1.Action_ACTION_USB_DETACH, Id: "1-2"}); r.Error != "" {
		t.Fatal(r.Error)
	}
}
