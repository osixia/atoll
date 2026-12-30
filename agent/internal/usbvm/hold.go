package usbvm

import (
	"context"
	"errors"
	"fmt"
	"log"
	"os"
	"os/exec"
	"path/filepath"

	"github.com/osixia/atoll/agent/internal/devhardware"
)

// heldDriver is the driver_override of a USB controller kept for the USB VM
// (HoldControllers): the one libvirt gives it too while the VM holds it.
const heldDriver = "vfio-pci"

// HostDrivers are the USB host drivers the command line of our ISO keeps
// the kernel from loading by itself (system-builder, KernelCommandLine):
// osixia-atoll-agent --hold-usb loads them once the controllers of the USB VM
// are kept from them.
var HostDrivers = []string{"xhci_pci", "xhci_pci_renesas", "ehci_pci", "ohci_pci", "uhci_hcd"}

// HoldControllers keeps the controllers given, which no driver of the
// computer holds yet, from the USB host drivers about to load: each marked
// heldDriver, which VFIO alone binds (ARCHITECTURE.md 11.6.2). A controller
// already bound is left as it is.
func HoldControllers(given []string) error {
	var failures error
	for _, pci := range given {
		if !pciAddress.MatchString(pci) {
			failures = errors.Join(failures, fmt.Errorf("USB controller %q", pci))
			continue
		}
		dir := filepath.Join(pciDevices, pci)
		if _, err := os.Lstat(filepath.Join(dir, "driver")); err == nil {
			continue
		}
		if err := writeFile(filepath.Join(dir, "driver_override"), []byte(heldDriver), 0); err != nil {
			failures = errors.Join(failures, err)
			continue
		}
		log.Printf("usbvm: USB controller %s kept for the USB VM", pci)
	}
	return failures
}

// LoadHostDrivers loads the USB host drivers, by name, which the command
// line forbids to load by alias only, then waits for the devices of the
// controllers left to the computer to be found, unauthorized
// (DenyByDefault) until AuthorizeKeptInputs.
// Run by osixia-atoll-agent --hold-usb, with the privileges the agent lacks.
func LoadHostDrivers(ctx context.Context) error {
	if err := exec.CommandContext(ctx, "/usr/sbin/modprobe", append([]string{"-a", "-q"}, HostDrivers...)...).Run(); err != nil {
		log.Printf("usbvm: USB host drivers: %v", err)
	}
	return exec.CommandContext(ctx, "/usr/bin/udevadm", "settle", "--timeout=10").Run()
}

// ReleaseControllers gives the computer back the USB controllers, and the
// card readers given with them, marked for the USB VM that no driver holds:
// libvirt clears its mark when it gives a
// controller back, not HoldControllers' of a VM that never held it. For the
// computer taking back its USB in an added session, and osixia-atoll recover.
func ReleaseControllers() error {
	entries, err := os.ReadDir(pciDevices)
	if err != nil {
		return err
	}
	root := sysRoot()
	var failures error
	for _, e := range entries {
		pci := e.Name()
		dir := filepath.Join(pciDevices, pci)
		if !pciAddress.MatchString(pci) || !devhardware.USBController(root, pci) && !devhardware.CardReader(root, pci) || read(filepath.Join(dir, "driver_override")) != heldDriver {
			continue
		}
		if _, err := os.Lstat(filepath.Join(dir, "driver")); err == nil {
			continue
		}
		err := errors.Join(
			writeFile(filepath.Join(dir, "driver_override"), []byte("\n"), 0),
			writeFile(filepath.Join(filepath.Dir(pciDevices), "drivers_probe"), []byte(pci), 0))
		if err != nil {
			log.Printf("usbvm: USB controller %s: %v", pci, err)
			failures = errors.Join(failures, err)
			continue
		}
		log.Printf("usbvm: USB controller %s given back to the computer", pci)
	}
	return failures
}
