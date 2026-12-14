package usbvm

import (
	"errors"
	"log"
	"os"
	"path/filepath"
	"regexp"

	"github.com/osixia/atoll/agent/internal/devhardware"
)

var pciAddress = regexp.MustCompile(`^[0-9a-f]{4}:[0-9a-f]{2}:[0-9a-f]{2}\.[0-7]$`)

// sysRoot is the root of sysfs pciDevices (…/bus/pci/devices) lies in.
func sysRoot() string { return filepath.Dir(filepath.Dir(filepath.Dir(pciDevices))) }

// holdPorts keeps the computer from driving what appears on the PCIe ports
// of the Thunderbolt and USB4 controllers given to the VM: the VM, holding
// the controller, opens the PCIe tunnels of the devices plugged in, which
// appear on the computer, not in the VM (ARCHITECTURE.md 11.6.1). Each port
// is marked devhardware.HeldPort, which no driver binds, the devices already
// behind it are removed, then its driver let go: nothing behind it is found
// again, its hotplug service gone. Before the VM starts, while the computer
// still drives the controller and the kernel ties it to its ports; an error
// when the ports of one are unknown: the VM does not start (failing closed).
func (m *Manager) holdPorts() error {
	root := sysRoot()
	for _, c := range m.Config.Controllers {
		if !devhardware.Thunderbolt(root, c.String()) {
			continue
		}
		ports := devhardware.ThunderboltPorts(root, c.String())
		if len(ports) == 0 {
			return errors.New("PCIe ports of the Thunderbolt controller " + c.String() + " unknown")
		}
		for _, port := range ports {
			if err := holdPort(port); err != nil {
				return err
			}
		}
		log.Printf("usbvm: PCIe ports %v of the Thunderbolt controller %s held from the computer", ports, c)
	}
	return nil
}

func holdPort(port string) error {
	dir := filepath.Join(pciDevices, port)
	if err := writeFile(filepath.Join(dir, "driver_override"), []byte(devhardware.HeldPort), 0); err != nil {
		return err
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	for _, e := range entries {
		if pciAddress.MatchString(e.Name()) {
			if err := writeFile(filepath.Join(dir, e.Name(), "remove"), []byte("1"), 0); err != nil {
				return err
			}
		}
	}
	if _, err := os.Lstat(filepath.Join(dir, "driver")); err == nil {
		if err := writeFile(filepath.Join(dir, "driver", "unbind"), []byte(port), 0); err != nil {
			return err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

// ReleasePorts gives the computer back the PCIe ports held: its driver binds
// them again, and the devices behind them are found again. Once it drives
// its Thunderbolt controllers again; for the computer taking back its USB,
// osixia-atoll recover too.
func ReleasePorts() error {
	var failures error
	for _, port := range devhardware.HeldPorts(sysRoot()) {
		dir := filepath.Join(pciDevices, port)
		err := errors.Join(
			writeFile(filepath.Join(dir, "driver_override"), []byte("\n"), 0),
			writeFile(filepath.Join(filepath.Dir(pciDevices), "drivers_probe"), []byte(port), 0),
			writeFile(filepath.Join(dir, "rescan"), []byte("1"), 0))
		if err != nil {
			log.Printf("usbvm: PCIe port %s: %v", port, err)
			failures = errors.Join(failures, err)
			continue
		}
		log.Printf("usbvm: PCIe port %s of a Thunderbolt controller given back to the computer", port)
	}
	return failures
}
