package usbdev

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
)

// fidoDescriptor is the report descriptor of the FIDO function of a
// security key.
var fidoDescriptor = []byte{
	0x06, 0xd0, 0xf1, 0x09, 0x01, 0xa1, 0x01,
	0x09, 0x20, 0x15, 0x00, 0x26, 0xff, 0x00, 0x75, 0x08, 0x95, 0x40, 0x81, 0x02,
	0x09, 0x21, 0x15, 0x00, 0x26, 0xff, 0x00, 0x75, 0x08, 0x95, 0x40, 0x91, 0x02,
	0xc0,
}

// keyboardDescriptor is the start of a boot keyboard: page 1, usage 6.
var keyboardDescriptor = []byte{0x05, 0x01, 0x09, 0x06, 0xa1, 0x01, 0x05, 0x07, 0x19, 0xe0, 0x29, 0xe7, 0x81, 0x02, 0xc0}

func TestFIDOHidraw(t *testing.T) {
	sys := t.TempDir()
	dir := filepath.Join(sys, "bus", "usb", "devices")
	put := func(iface, hid, node string, rd []byte) {
		d := filepath.Join(dir, iface, hid)
		if err := os.MkdirAll(filepath.Join(d, "hidraw", node), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(d, "report_descriptor"), rd, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write(t, filepath.Join(dir, "1-4", "idVendor"), "1050")
	put("1-4:1.0", "0003:1050:0407.0001", "hidraw0", keyboardDescriptor)
	put("1-4:1.1", "0003:1050:0407.0002", "hidraw1", fidoDescriptor)
	write(t, filepath.Join(dir, "1-5", "idVendor"), "046d")
	put("1-5:1.0", "0003:046D:C31C.0003", "hidraw2", keyboardDescriptor)
	if got := FIDOHidraw(dir, "1-4"); !slices.Equal(got, []string{"hidraw1"}) {
		t.Fatalf("FIDOHidraw = %v", got)
	}
	devices, err := Scan(sys)
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range devices {
		if d.SecurityKey != (d.BusId == "1-4") {
			t.Errorf("%s: security key %v", d.BusId, d.SecurityKey)
		}
	}
}

func TestHostFIDO(t *testing.T) {
	root := t.TempDir()
	class := filepath.Join(root, "class", "hidraw")
	if err := os.MkdirAll(class, 0o755); err != nil {
		t.Fatal(err)
	}
	add := func(node, device string, rd []byte) {
		dir := filepath.Join(root, "devices", device)
		if err := os.MkdirAll(filepath.Join(dir, "hidraw", node), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "report_descriptor"), rd, 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(filepath.Join(dir, "hidraw", node), filepath.Join(class, node)); err != nil {
			t.Fatal(err)
		}
	}
	add("hidraw0", "pci0/i2c-1/0018:044E:120A.0001", fidoDescriptor)
	add("hidraw1", "pci0/usb1/1-1/1-1:1.0/0003:1050:0407.0004", keyboardDescriptor)
	add("hidraw2", "pci0/usb1/1-1/1-1:1.1/0003:1050:0407.0005", fidoDescriptor)
	add("hidraw3", "virtual/misc/uhid/0003:1050:0407.0006", fidoDescriptor)
	got := HostFIDO(class)
	if want := []HostKey{{Node: "hidraw2", Device: "0003:1050:0407.0005", USB: "1-1"}}; !slices.Equal(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}

func TestUPS(t *testing.T) {
	sys := t.TempDir()
	dir := filepath.Join(sys, "bus", "usb", "devices")
	write(t, filepath.Join(dir, "1-6", "idVendor"), "1234")
	write(t, filepath.Join(dir, "1-6:1.0", "bInterfaceClass"), "03")
	if HIDRead(dir, "1-6") {
		t.Fatal("read before its driver")
	}
	hid := filepath.Join(dir, "1-6:1.0", "0003:1234:0001.0001")
	write(t, filepath.Join(hid, "report_descriptor"), string([]byte{0x05, 0x84, 0x09, 0x04, 0xa1, 0x01, 0xc0}))
	if err := os.MkdirAll(filepath.Join(hid, "hidraw", "hidraw0"), 0o755); err != nil {
		t.Fatal(err)
	}
	if !HIDRead(dir, "1-6") || !slices.Equal(UPSHidraw(dir, "1-6"), []string{"hidraw0"}) || len(FIDOHidraw(dir, "1-6")) != 0 {
		t.Fatal("not a UPS")
	}
	devices, err := Scan(sys)
	if err != nil || len(devices) != 1 || !devices[0].Ups || devices[0].SecurityKey {
		t.Fatalf("%v %v", devices, err)
	}
}
