package usbvm

import (
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"regexp"
	"strings"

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

// The dock's USB4 driver can time out while libvirt returns the controller.
// Only retry an unbound supplier of a port we still hold. Never displace
// another driver, or clear a reservation on the controller.
func restoreSupplier(dir string) error {
	links, err := filepath.Glob(filepath.Join(dir, "supplier:pci:*"))
	if err != nil {
		return err
	}
	for _, link := range links {
		pci := strings.TrimPrefix(filepath.Base(link), "supplier:pci:")
		if !pciAddress.MatchString(pci) || !devhardware.Thunderbolt(sysRoot(), pci) {
			continue
		}
		controller := filepath.Join(pciDevices, pci)
		driver := filepath.Join(controller, "driver")
		if target, err := os.Readlink(driver); err == nil && filepath.Base(target) == "thunderbolt" {
			continue
		} else if !os.IsNotExist(err) {
			return fmt.Errorf("controller %s not returned to thunderbolt", pci)
		}
		override, err := os.ReadFile(filepath.Join(controller, "driver_override"))
		if mark := strings.TrimSpace(string(override)); err != nil || mark != "(null)" && mark != "" {
			return fmt.Errorf("controller %s still reserved", pci)
		}
		if err := writeFile(filepath.Join(filepath.Dir(pciDevices), "drivers_probe"), []byte(pci), 0); err != nil {
			return err
		}
		if target, err := os.Readlink(driver); err != nil || filepath.Base(target) != "thunderbolt" {
			return fmt.Errorf("controller %s still without thunderbolt driver", pci)
		}
	}
	return nil
}

func releasePort(port string) error {
	dir := filepath.Join(pciDevices, port)
	if err := restoreSupplier(dir); err != nil {
		return err
	}
	override := filepath.Join(dir, "driver_override")
	if err := writeFile(override, []byte("\n"), 0); err != nil {
		return err
	}
	// Keep the marker for the next recovery pass if any step failed.
	retry := func(err error) error {
		return errors.Join(err, writeFile(override, []byte(devhardware.HeldPort), 0))
	}
	if err := writeFile(filepath.Join(filepath.Dir(pciDevices), "drivers_probe"), []byte(port), 0); err != nil {
		return retry(err)
	}
	if target, err := os.Readlink(filepath.Join(dir, "driver")); err != nil || filepath.Base(target) != "pcieport" {
		return retry(errors.New("PCIe port driver unavailable"))
	}
	if err := writeFile(filepath.Join(dir, "rescan"), []byte("1"), 0); err != nil {
		return retry(err)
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
		if err := releasePort(port); err != nil {
			log.Printf("usbvm: PCIe port %s: %v", port, err)
			failures = errors.Join(failures, err)
			continue
		}
		log.Printf("usbvm: PCIe port %s of a Thunderbolt controller given back to the computer", port)
	}
	return failures
}

// ReleaseAll gives the computer back the USB controllers marked for the USB
// VM, then the PCIe ports held: a port is never given back before its
// Thunderbolt controller (restoreSupplier), whose mark ReleaseControllers
// clears. Once the VM is confirmed stopped; for osixia-atoll recover.
func ReleaseAll() error {
	return errors.Join(ReleaseControllers(), ReleasePorts())
}
