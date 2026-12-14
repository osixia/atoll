package usbvm

import (
	"context"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

// reservedCheck is how often the reserved devices are checked, and
// reservedSettle how long QEMU gets to take them when the VM starts.
const (
	reservedCheck  = 2 * time.Second
	reservedSettle = 5 * time.Second
)

// usbDevices lists the USB devices of the host; a variable for the tests.
var usbDevices = "/sys/bus/usb/devices"

// keepReserved gives back to the VM, until ctx ends, the host devices
// reserved for it in development (ARCHITECTURE.md 11.6.5) that the host
// drives again: plugged in again, a device gets another address, which the
// definition libvirt made of the VM no longer names, and the host takes it,
// a keyboard typing in the session without being asked about.
func (m *Manager) keepReserved(ctx context.Context) {
	if len(m.Config.Devices) == 0 {
		return
	}
	select {
	case <-ctx.Done():
		return
	case <-time.After(reservedSettle):
	}
	for {
		for _, d := range m.Config.Devices {
			if hostDrives(d) {
				m.giveBack(ctx, d)
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(reservedCheck):
		}
	}
}

// plugged keeps the devices present on the host. A device unplugged between
// this reading and the start of the VM makes that start fail, and try again.
func plugged(devices []Device) []Device {
	var kept []Device
	for _, d := range devices {
		dirs, _ := filepath.Glob(filepath.Join(usbDevices, "*"))
		if slices.ContainsFunc(dirs, func(dir string) bool {
			return ValidBusID(filepath.Base(dir)) && hexFile(dir, "idVendor") == fmt.Sprintf("%04x", d.Vendor) && hexFile(dir, "idProduct") == fmt.Sprintf("%04x", d.Product)
		}) {
			kept = append(kept, d)
			continue
		}
		log.Printf("usbvm: %04x:%04x is not plugged in, left out for now", d.Vendor, d.Product)
	}
	return kept
}

// hostDrives tells whether a driver of the host, not QEMU, drives a device
// d present on the host.
func hostDrives(d Device) bool {
	dirs, _ := filepath.Glob(filepath.Join(usbDevices, "*"))
	for _, dir := range dirs {
		if !ValidBusID(filepath.Base(dir)) || hexFile(dir, "idVendor") != fmt.Sprintf("%04x", d.Vendor) || hexFile(dir, "idProduct") != fmt.Sprintf("%04x", d.Product) {
			continue
		}
		drivers, _ := filepath.Glob(filepath.Join(dir, filepath.Base(dir)+":*", "driver"))
		for _, driver := range drivers {
			if target, err := os.Readlink(driver); err == nil && filepath.Base(target) != "usbfs" {
				return true
			}
		}
	}
	return false
}

func hexFile(dir, name string) string {
	b, _ := os.ReadFile(filepath.Join(dir, name))
	return strings.TrimSpace(string(b))
}

// giveBack passes d again to the running VM, after removing the device the
// VM kept from its former plug.
func (m *Manager) giveBack(ctx context.Context, d Device) {
	xml := []byte(fmt.Sprintf("<hostdev mode='subsystem' type='usb'><source><vendor id='0x%04x'/><product id='0x%04x'/></source></hostdev>", d.Vendor, d.Product))
	_, _ = m.virsh(ctx, xml, "detach-device", m.Config.Name, "/dev/stdin", "--live")
	if _, err := m.virsh(ctx, xml, "attach-device", m.Config.Name, "/dev/stdin", "--live"); err != nil {
		log.Printf("usbvm: give back %04x:%04x: %v", d.Vendor, d.Product, err)
		return
	}
	log.Printf("usbvm: %04x:%04x given back to the VM", d.Vendor, d.Product)
}

// WithoutAdapters leaves the Bluetooth adapters of the host out of the
// devices reserved for the VM in development: given alone to the VM, an
// adapter that starts its firmware comes back to the host as another
// device, which QEMU resets when it is given back, endlessly (essai du 27
// octobre 2026). With its controller (stage B), it stays in the VM.
func WithoutAdapters(devices []Device) []Device {
	var kept []Device
	for _, d := range devices {
		if hostAdapter(d) {
			log.Printf("usbvm: %04x:%04x is a Bluetooth adapter, kept by the host without its controller", d.Vendor, d.Product)
			continue
		}
		kept = append(kept, d)
	}
	return kept
}

// hostAdapter tells whether d, present on the host, is a Bluetooth adapter,
// all of its functions Bluetooth controllers.
func hostAdapter(d Device) bool {
	dirs, _ := filepath.Glob(filepath.Join(usbDevices, "*"))
	for _, dir := range dirs {
		if !ValidBusID(filepath.Base(dir)) || hexFile(dir, "idVendor") != fmt.Sprintf("%04x", d.Vendor) || hexFile(dir, "idProduct") != fmt.Sprintf("%04x", d.Product) {
			continue
		}
		ifaces, _ := filepath.Glob(filepath.Join(dir, filepath.Base(dir)+":*"))
		adapter := len(ifaces) > 0
		for _, i := range ifaces {
			adapter = adapter && hexFile(i, "bInterfaceClass") == "e0" && hexFile(i, "bInterfaceSubClass") == "01" && hexFile(i, "bInterfaceProtocol") == "01"
		}
		if adapter {
			return true
		}
	}
	return false
}
