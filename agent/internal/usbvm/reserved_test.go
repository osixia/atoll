package usbvm

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestHostDrives(t *testing.T) {
	root := t.TempDir()
	usbDevices = root
	t.Cleanup(func() { usbDevices = "/sys/bus/usb/devices" })
	plug := func(busID, vendor, product, driver string) {
		dir := filepath.Join(root, busID)
		iface := filepath.Join(dir, busID+":1.0")
		if err := os.MkdirAll(iface, 0755); err != nil {
			t.Fatal(err)
		}
		_ = os.WriteFile(filepath.Join(dir, "idVendor"), []byte(vendor+"\n"), 0644)
		_ = os.WriteFile(filepath.Join(dir, "idProduct"), []byte(product+"\n"), 0644)
		_ = os.Symlink("../../../bus/usb/drivers/"+driver, filepath.Join(iface, "driver"))
	}
	keyboard := Device{0x413c, 0x2003}
	if hostDrives(keyboard) {
		t.Fatal("absent, yet driven")
	}
	plug("1-2", "413c", "2003", "usbfs")
	if hostDrives(keyboard) {
		t.Fatal("held by QEMU, yet driven by the host")
	}
	plug("1-3", "413c", "2003", "usbhid")
	if !hostDrives(keyboard) {
		t.Fatal("plugged in again and driven by the host, not seen")
	}
	if hostDrives(Device{0x0781, 0x5581}) {
		t.Fatal("another device seen")
	}
}

func TestPluggedLeavesOutAbsentDevices(t *testing.T) {
	root := t.TempDir()
	usbDevices = root
	t.Cleanup(func() { usbDevices = "/sys/bus/usb/devices" })
	dir := filepath.Join(root, "1-7.3")
	if err := os.MkdirAll(dir, 0755); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(dir, "idVendor"), []byte("0bda\n"), 0644)
	_ = os.WriteFile(filepath.Join(dir, "idProduct"), []byte("132d\n"), 0644)
	camera, absent := Device{0x0bda, 0x132d}, Device{0x1d5c, 0x7102}
	got := plugged([]Device{absent, camera})
	if len(got) != 1 || got[0] != camera {
		t.Fatalf("plugged = %v", got)
	}
	// libvirt turns an optional device that is missing into a usb-host without
	// any filter, which takes whatever device QEMU can open.
	if strings.Contains(DomainXML(Config{Devices: []Device{camera}}), "startupPolicy") {
		t.Fatal("a device may be optional in the definition of the VM")
	}
}

func TestWithoutAdapters(t *testing.T) {
	root := t.TempDir()
	usbDevices = root
	t.Cleanup(func() { usbDevices = "/sys/bus/usb/devices" })
	plug := func(busID, vendor, product, class string) {
		dir := filepath.Join(root, busID)
		for _, n := range []string{"1.0", "1.1"} {
			iface := filepath.Join(dir, busID+":"+n)
			if err := os.MkdirAll(iface, 0755); err != nil {
				t.Fatal(err)
			}
			_ = os.WriteFile(filepath.Join(iface, "bInterfaceClass"), []byte(class+"\n"), 0644)
			_ = os.WriteFile(filepath.Join(iface, "bInterfaceSubClass"), []byte("01\n"), 0644)
			_ = os.WriteFile(filepath.Join(iface, "bInterfaceProtocol"), []byte("01\n"), 0644)
		}
		_ = os.WriteFile(filepath.Join(dir, "idVendor"), []byte(vendor+"\n"), 0644)
		_ = os.WriteFile(filepath.Join(dir, "idProduct"), []byte(product+"\n"), 0644)
	}
	plug("1-14", "8087", "0026", "e0")
	plug("1-7.3", "0bda", "132d", "0e")
	got := WithoutAdapters([]Device{{0x8087, 0x0026}, {0x0bda, 0x132d}, {0x0781, 0x5581}})
	if len(got) != 2 || got[0] != (Device{0x0bda, 0x132d}) || got[1] != (Device{0x0781, 0x5581}) {
		t.Fatalf("kept %v", got)
	}
}
