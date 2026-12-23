package main

import (
	"testing"

	"github.com/osixia/atoll/agent/internal/usbvm"
	"github.com/osixia/atoll/contracts/agentipc"
	"github.com/osixia/atoll/contracts/devices"
)

func TestManagedHostUSBDescriptorsCheckAllInterfaces(t *testing.T) {
	// Storage plus a second configuration that exposes a network adapter.
	storage := []byte{9, 4, 0, 0, 1, 8, 6, 80, 0}
	network := []byte{9, 4, 0, 0, 2, 2, 6, 0, 0}
	raw := append(storage, network...)
	interfaces, err := managedHostUSBInterfaces(raw)
	if err != nil {
		t.Fatal(err)
	}
	if kind, _ := devices.USBKind(0, interfaces); kind != devices.KindNetwork {
		t.Fatalf("USB network function was missed: %s", kind)
	}
	if _, err := managedHostUSBInterfaces(raw[:len(raw)-1]); err == nil {
		t.Fatal("a truncated descriptor was accepted")
	}
}

func TestManagedHostUSBAddressIsCanonical(t *testing.T) {
	address, err := parseHostUSBAddress("3:7")
	if err != nil {
		t.Fatal(err)
	}
	if actual, ok := parseHostUSBAlias(address.alias()); !ok || actual != address {
		t.Fatal("the libvirt device alias did not identify the same port")
	}
	for _, invalid := range []string{"3:0", "3:128", "3:+7", "03:7", "3:7:8", "../3:7"} {
		if _, err := parseHostUSBAddress(invalid); err == nil {
			t.Fatalf("invalid USB address accepted: %q", invalid)
		}
	}
}

// A device of the computer is given only if it is the one shown: another at
// its address, or a request without its mark, gets nothing, and nothing is
// asked to libvirt.
func TestHostUSBOnlyTheDeviceShown(t *testing.T) {
	plug := fakeHostUSB(t)
	plug("3-1", "4", "A")
	shown := agentipc.HostUSBMark(hostUSBRoot, "3-1")
	t.Setenv("PATH", t.TempDir())
	a := managedUSBAccess{rules: &deviceRules{}, access: &deviceAccess{}, computer: func() bool { return true }}
	d := &managedIslet{uuid: "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"}
	give := func(address hostUSBAddress, mark string) error {
		return a.change(t.Context(), d, "debian", address, mark, true, nil)
	}
	if err := give(hostUSBAddress{3, 4}, ""); err != usbvm.ErrOther {
		t.Fatalf("given without its mark: %v", err)
	}
	plug("3-1", "4", "B")
	if err := give(hostUSBAddress{3, 4}, shown); err != usbvm.ErrOther {
		t.Fatalf("another at its address given: %v", err)
	}
	plug("3-1", "5", "A")
	if err := give(hostUSBAddress{3, 4}, shown); err != usbvm.ErrGone {
		t.Fatalf("plugged in again, given: %v", err)
	}
}
