package usbvm

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/osixia/atoll/agent/internal/devhardware"
)

// thunderboltSys builds a sysfs with a USB4 controller tied to its PCIe port,
// a dock behind the port, and the driver of the port.
func thunderboltSys(t *testing.T, linked bool) (port string) {
	t.Helper()
	root := t.TempDir()
	old := pciDevices
	pciDevices = filepath.Join(root, "bus/pci/devices")
	t.Cleanup(func() { pciDevices = old })
	files := map[string]string{
		"0000:00:0d.2/class":               "0x0c0340",
		"0000:00:07.0/class":               "0x060400",
		"0000:00:07.0/driver_override":     "(null)",
		"0000:00:07.0/rescan":              "",
		"0000:00:07.0/0000:2d:00.0/remove": "",
		"../drivers/pcieport/unbind":       "",
		"../drivers_probe":                 "",
	}
	for name, value := range files {
		path := filepath.Join(pciDevices, name)
		_ = os.MkdirAll(filepath.Dir(path), 0o755)
		_ = os.WriteFile(path, []byte(value), 0o644)
	}
	port = filepath.Join(pciDevices, "0000:00:07.0")
	_ = os.Symlink(filepath.Join(root, "bus/pci/drivers/pcieport"), filepath.Join(port, "driver"))
	if linked {
		_ = os.Symlink(root, filepath.Join(pciDevices, "0000:00:0d.2", "consumer:pci:0000:00:07.0"))
	}
	return port
}

// Before the VM gets a Thunderbolt controller, the computer stops driving its
// PCIe port: marked, the dock behind removed, its driver let go; given back
// after.
func TestThunderboltPortsHeldThenGivenBack(t *testing.T) {
	port := thunderboltSys(t, true)
	controllers, _ := ParseControllers("0000:00:14.0,0000:00:0d.2")
	m := &Manager{Config: Config{Controllers: controllers}}
	if err := m.holdPorts(); err != nil {
		t.Fatal(err)
	}
	if got := read(filepath.Join(port, "driver_override")); got != devhardware.HeldPort {
		t.Fatalf("port not marked: %q", got)
	}
	if read(filepath.Join(port, "0000:2d:00.0/remove")) != "1" {
		t.Error("dock behind the port not removed")
	}
	if read(filepath.Join(pciDevices, "../drivers/pcieport/unbind")) != "0000:00:07.0" {
		t.Error("driver of the port not let go")
	}
	ReleasePorts()
	if got := read(filepath.Join(port, "driver_override")); got != "" {
		t.Errorf("port still marked: %q", got)
	}
	if read(filepath.Join(pciDevices, "../drivers_probe")) != "0000:00:07.0" || read(filepath.Join(port, "rescan")) != "1" {
		t.Error("port not given back to its driver")
	}
}

// Without its ports known, the VM does not get the controller.
func TestThunderboltPortsUnknownFailClosed(t *testing.T) {
	thunderboltSys(t, false)
	controllers, _ := ParseControllers("0000:00:0d.2")
	m := &Manager{Config: Config{Controllers: controllers}}
	if err := m.holdPorts(); err == nil {
		t.Fatal("Thunderbolt controller given with unknown PCIe ports")
	}
}
