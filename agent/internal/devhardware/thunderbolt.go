package devhardware

import (
	"os"
	"path/filepath"
	"strings"
)

// HeldPort is the driver_override osixia-atoll-agent gives a PCIe port of a
// Thunderbolt controller the USB VM holds: no driver of the computer binds
// it, so that no device the VM tunnels there is ever found, and the mark
// tells osixia-atoll-agent, osixia-atoll recover and recover-dev.sh which ports to
// give back (usbvm.HoldPorts).
const HeldPort = "osixia-atoll-usbvm"

func driverName(root, pci string) string {
	target, err := os.Readlink(filepath.Join(root, "bus/pci/devices", pci, "driver"))
	if err != nil {
		return ""
	}
	return filepath.Base(target)
}

// Thunderbolt is a Thunderbolt or USB4 controller: its host interface (USB4,
// class 0x0c0340), or that of Thunderbolt 3 (class 0x088000), driven by the
// thunderbolt driver, or by vfio-pci once given to the USB VM.
func Thunderbolt(root, pci string) bool {
	switch attribute(root, pci, "class") {
	case "0x0c0340":
		return true
	case "0x088000":
		d := driverName(root, pci)
		return d == "thunderbolt" || d == "vfio-pci"
	}
	return false
}

// ThunderboltPorts lists the PCIe ports where the devices the Thunderbolt
// controller nhi tunnels appear on the computer: the bridges the kernel ties
// to it (device links consumer:pci:…, made by its thunderbolt driver), or,
// once the USB VM holds it and the links are gone, the ports osixia-atoll-agent
// marked HeldPort. Nil when none is known: the controller is not given.
func ThunderboltPorts(root, nhi string) []string {
	var ports []string
	links, _ := filepath.Glob(filepath.Join(root, "bus/pci/devices", nhi, "consumer:pci:*"))
	for _, l := range links {
		port := strings.TrimPrefix(filepath.Base(l), "consumer:pci:")
		if pciName.MatchString(port) && strings.HasPrefix(attribute(root, port, "class"), "0x0604") {
			ports = append(ports, port)
		}
	}
	if len(ports) > 0 || driverName(root, nhi) != "vfio-pci" {
		return ports
	}
	return HeldPorts(root)
}

// HeldPorts lists the PCIe ports marked HeldPort.
func HeldPorts(root string) []string {
	var ports []string
	entries, _ := os.ReadDir(filepath.Join(root, "bus/pci/devices"))
	for _, e := range entries {
		id := e.Name()
		if pciName.MatchString(id) && attribute(root, id, "driver_override") == HeldPort {
			ports = append(ports, id)
		}
	}
	return ports
}
