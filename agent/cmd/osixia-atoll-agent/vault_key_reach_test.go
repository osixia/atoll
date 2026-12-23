package main

import (
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/osixia/atoll/agent/internal/holders"
	"github.com/osixia/atoll/contracts/agentipc"
)

// TestKeyReachComputer: the USB held by the computer, a key is reached on
// it, noted, then said held by an islet once its driver leaves it, and
// forgotten once unplugged.
func TestKeyReachComputer(t *testing.T) {
	root := t.TempDir()
	class := filepath.Join(root, "class")
	usbDevices := filepath.Join(root, "usb")
	device := filepath.Join(root, "devices", "usb1", "1-1", "1-1:1.1", "0003:1050:0407.0005")
	for _, d := range []string{class, filepath.Join(usbDevices, "1-1"), filepath.Join(device, "hidraw", "hidraw2")} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	fido := []byte{0x06, 0xd0, 0xf1, 0x09, 0x01, 0xa1, 0x01, 0x09, 0x20, 0x15, 0x00, 0x26, 0xff, 0x00, 0x75, 0x08, 0x95, 0x40, 0x81, 0x02, 0xc0}
	if err := os.WriteFile(filepath.Join(device, "report_descriptor"), fido, 0o644); err != nil {
		t.Fatal(err)
	}
	devnum := filepath.Join(usbDevices, "1-1", "devnum")
	if err := os.WriteFile(devnum, []byte("8\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	for name, value := range map[string]string{"busnum": "1", "idVendor": "1050", "idProduct": "0407"} {
		if err := os.WriteFile(filepath.Join(usbDevices, "1-1", name), []byte(value), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	node := filepath.Join(class, "hidraw2")
	if err := os.Symlink(filepath.Join(device, "hidraw", "hidraw2"), node); err != nil {
		t.Fatal(err)
	}
	k := &keyReach{class: class, usbDevices: usbDevices, holder: func() holders.Holder { return holders.Computer }}
	// Not followed by the kernel here: the channel never closes.
	k.watch.Do(func() {})
	ids, _ := k.presence()
	if !slices.Equal(ids, []string{"computer:0003:1050:0407.0005"}) || len(k.inIslets()) != 0 {
		t.Fatalf("plugged: %v, in islets %v", ids, k.inIslets())
	}
	// Given to an islet: its hidraw node gone.
	os.Remove(node)
	if ids, _ := k.presence(); len(ids) != 0 {
		t.Fatalf("in an islet, reached: %v", ids)
	}
	if got := k.inIslets(); !slices.Equal(got, []string{"usb-" + agentipc.USBRef("1-1", agentipc.HostUSBMark(usbDevices, "1-1"))}) {
		t.Fatalf("in an islet: %v", got)
	}
	// Unplugged, another device at the same place: forgotten.
	if err := os.WriteFile(devnum, []byte("9\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if got := k.inIslets(); len(got) != 0 {
		t.Fatalf("unplugged: %v", got)
	}
}
