package usbvm

import (
	"os"
	"path/filepath"
	"testing"
)

// The controllers of the USB VM, without driver from power-on, are marked
// before the USB drivers load, a controller already bound left as it is;
// given back to the computer only when no driver holds them, never one
// that VFIO holds for a running VM.
func TestHoldControllers(t *testing.T) {
	root := t.TempDir()
	old := pciDevices
	pciDevices = filepath.Join(root, "bus/pci/devices")
	t.Cleanup(func() { pciDevices = old })
	for name, value := range map[string]string{
		"0000:00:14.0/class":           "0x0c0330",
		"0000:00:14.0/driver_override": "(null)",
		"0000:00:0d.0/class":           "0x0c0330",
		"0000:00:0d.0/driver_override": "(null)",
		"0000:05:00.0/class":           "0x0c0330",
		"0000:05:00.0/driver_override": "(null)",
		"0000:00:14.5/class":           "0x080501",
		"0000:00:14.5/driver_override": "(null)",
		"0000:00:02.0/class":           "0x030000",
		"0000:00:02.0/driver_override": "vfio-pci",
		"../drivers_probe":             "",
	} {
		path := filepath.Join(pciDevices, name)
		_ = os.MkdirAll(filepath.Dir(path), 0o755)
		_ = os.WriteFile(path, []byte(value), 0o644)
	}
	// 05:00.0 already driven by the computer.
	_ = os.Symlink(filepath.Join(root, "bus/pci/drivers/xhci_hcd"), filepath.Join(pciDevices, "0000:05:00.0/driver"))
	if err := HoldControllers([]string{"0000:00:14.0", "0000:00:14.5", "0000:00:0d.0", "0000:05:00.0"}); err != nil {
		t.Fatal(err)
	}
	for pci, want := range map[string]string{"0000:00:14.0": "vfio-pci", "0000:00:0d.0": "vfio-pci", "0000:05:00.0": "(null)"} {
		if got := read(filepath.Join(pciDevices, pci, "driver_override")); got != want {
			t.Fatalf("%s: %q, not %q", pci, got, want)
		}
	}
	if err := HoldControllers([]string{"0000:00:14.0/../x"}); err == nil {
		t.Fatal("bad address accepted")
	}
	// 0d.0 held by VFIO for the VM: kept.
	_ = os.Symlink(filepath.Join(root, "bus/pci/drivers/vfio-pci"), filepath.Join(pciDevices, "0000:00:0d.0/driver"))
	if err := ReleaseControllers(); err != nil {
		t.Fatal(err)
	}
	for pci, want := range map[string]string{"0000:00:14.0": "", "0000:00:14.5": "", "0000:00:0d.0": "vfio-pci", "0000:00:02.0": "vfio-pci"} {
		if got := read(filepath.Join(pciDevices, pci, "driver_override")); got != want {
			t.Fatalf("after release, %s: %q, not %q", pci, got, want)
		}
	}
	if got := read(filepath.Join(pciDevices, "../drivers_probe")); got != "0000:00:14.5" {
		t.Fatalf("probed: %q", got)
	}
}
