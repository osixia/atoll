package usbvm

import (
	"context"
	"log"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"
	"google.golang.org/protobuf/proto"

	"github.com/osixia/atoll/agent/internal/uevent"
	"github.com/osixia/atoll/agent/internal/usbdev"
	usbvmv1 "github.com/osixia/atoll/agent/internal/usbvmproto/v1"
	kinds "github.com/osixia/atoll/contracts/devices"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
)

// On our ISO, the keyboards and mice plugged in behind the controllers the
// computer keeps (kept.go) follow the admission of those of the USB VM,
// without exception (ARCHITECTURE.md 11.6.1, « Quels contrôleurs »): a
// Manager made for them alone (RunKept) reads their inventory in sysfs and
// their input devices itself, held from every other reader of the kernel
// (vminput.ServeExclusive), and replays them once admitted, as those of the
// VM. The compositor leaves their own input devices alone (the udev rule of
// osixia-atoll-station, LIBINPUT_IGNORE_DEVICE), so that nothing they type
// reaches the session before osixia-atoll-agent holds them.

// KeptPrefix marks, for the interface, the devices of the sockets the
// computer keeps among those of the USB VM (WithKept): their bus
// identifiers, of the computer, could be those of devices of the VM.
const KeptPrefix = "computer-"

// keptSettle is how soon RunKept looks again at a device whose input
// functions have no driver yet; a variable for the tests.
var keptSettle = 500 * time.Millisecond

// RunKept serves, until ctx ends, the keyboards and mice of the sockets the
// computer keeps on our ISO: their inventory at each event of the kernel
// for USB, their input read from the streams serve serves as the VM does
// (vminput.ServeExclusive, with KeptDevice). Nothing when the kernel
// authorizes USB devices by default, which never happens on our ISO
// (KeepInputsOnly).
func (m *Manager) RunKept(ctx context.Context, serve func(stream *os.File)) {
	if read(authorizedDefault) != "0" {
		return
	}
	m.mu.Lock()
	m.kept = true
	m.mu.Unlock()
	events, err := uevent.Watch("usb")
	if err != nil {
		log.Printf("usbvm: kept sockets: USB events: %v; looking every %s", err, keptRetry)
	}
	go m.keptInput(ctx, serve)
	defer m.set(false, nil)
	for {
		devices, settled := keptInventory(usbDevices)
		m.set(true, devices)
		wait := keptRetry
		if events != nil {
			wait = time.Hour
		}
		if !settled {
			wait = keptSettle
		}
		select {
		case <-ctx.Done():
			return
		case <-events:
		case <-time.After(wait):
		}
	}
}

// keptInput reads the input devices of the sockets the computer keeps
// through a pair of sockets, serve serving the other end as in the VM,
// until ctx ends.
func (m *Manager) keptInput(ctx context.Context, serve func(*os.File)) {
	for ctx.Err() == nil {
		fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
		if err != nil {
			log.Printf("usbvm: kept sockets: input: %v", err)
		} else {
			go serve(os.NewFile(uintptr(fds[0]), "kept-input"))
			if err := m.readInputFrom(ctx, os.NewFile(uintptr(fds[1]), "kept-input")); err != nil && ctx.Err() == nil {
				log.Printf("usbvm: kept sockets: input: %v", err)
			}
		}
		select {
		case <-ctx.Done():
		case <-time.After(inputRetry):
		}
	}
}

// KeptDevice tells the USB device of the computer an input device belongs
// to: the last bus identifier of its path in sysfs; none for a virtual one,
// those osixia-atoll-agent makes (uinput, uhid), nor for a device lent by
// USB/IP (vhci_hcd).
func KeptDevice(target, _ string) (string, bool) {
	if strings.Contains(target, "/virtual/") || strings.Contains(target, "vhci_hcd") {
		return "", false
	}
	busID := ""
	for _, part := range strings.Split(target, "/") {
		if ValidBusID(part) {
			busID = part
		}
	}
	return busID, busID != ""
}

// keptInventory lists the devices of the computer that have an input
// function (HID), as the VM declares its own: what the admission needs,
// read in sysfs, which the kernel writes from what the device declares.
// Hubs, devices without HID and those lent by USB/IP are left out. settled
// is false while an authorized input function waits for its driver: a
// security key is told only once its FIDO function is bound, and is not
// listed before, so that its keyboard is never admitted meanwhile.
func keptInventory(root string) (devices []*usbvmv1.Device, settled bool) {
	settled = true
	entries, _ := os.ReadDir(root)
	for _, e := range entries {
		name := e.Name()
		if !ValidBusID(name) || len(devices) >= maxDevices {
			continue
		}
		dir := filepath.Join(root, name)
		if real, err := filepath.EvalSymlinks(dir); err != nil || strings.Contains(real, "vhci_hcd") {
			continue
		}
		class := hexValue(filepath.Join(dir, "bDeviceClass"))
		if class == 0x09 {
			continue
		}
		d := &usbvmv1.Device{BusId: name, VendorId: hexValue(filepath.Join(dir, "idVendor")), ProductId: hexValue(filepath.Join(dir, "idProduct")),
			Manufacturer: keptText(filepath.Join(dir, "manufacturer")), Product: keptText(filepath.Join(dir, "product")),
			Serial: keptText(filepath.Join(dir, "serial")), DeviceClass: class, Number: usbdev.Number(root, name),
			SpeedKbps: usbdev.Speed(root, name)}
		hid, ready := false, true
		var current []kinds.Interface
		subs, _ := os.ReadDir(dir)
		for _, s := range subs {
			if !strings.HasPrefix(s.Name(), name+":") {
				continue
			}
			sub := filepath.Join(dir, s.Name())
			i := kinds.Interface{Class: int(hexValue(filepath.Join(sub, "bInterfaceClass"))), Subclass: int(hexValue(filepath.Join(sub, "bInterfaceSubClass"))),
				Protocol: int(hexValue(filepath.Join(sub, "bInterfaceProtocol")))}
			current = append(current, i)
			if i.Class != 0x03 {
				continue
			}
			hid = true
			if read(filepath.Join(sub, "authorized")) != "1" {
				continue
			}
			if _, err := os.Lstat(filepath.Join(sub, "driver")); err != nil {
				ready = false
				continue
			}
			functions, _ := filepath.Glob(filepath.Join(sub, "0003:*", "report_descriptor"))
			for _, f := range functions {
				if raw, err := os.ReadFile(f); err == nil && kinds.IsFIDO(raw) {
					d.SecurityKey = true
				} else if err == nil && kinds.IsUPS(raw) {
					d.Ups = true
				}
			}
		}
		if !hid {
			continue
		}
		if !ready {
			settled = false
			continue
		}
		d.Interfaces = usbdev.Functions(dir, current)
		devices = append(devices, d)
	}
	return devices, settled
}

// hexValue reads a number of sysfs written in hexadecimal, bounded to a
// byte or two as the descriptors are; 0 when missing or invalid.
func hexValue(path string) uint32 {
	v, err := strconv.ParseUint(read(path), 16, 16)
	if err != nil {
		return 0
	}
	return uint32(v)
}

// keptText reads a string a device declares, empty when it does not fit
// what the VM may declare (check).
func keptText(path string) string {
	s := read(path)
	if checkText(s, maxText) != nil {
		return ""
	}
	return s
}

// WithKept adds to the state of the USB VM, for the interface, the devices
// of the sockets the computer keeps, their bus identifiers after
// KeptPrefix. Their keyboards are asked about with those of the VM: listed
// even while the VM is not connected.
func WithKept(vm, kept *agentv1.UsbVm) *agentv1.UsbVm {
	if kept == nil || len(kept.Devices) == 0 {
		return vm
	}
	if vm == nil {
		vm = &agentv1.UsbVm{}
	}
	if !vm.Connected {
		vm.Devices = nil
	}
	vm.Connected = true
	for _, d := range kept.Devices {
		d = proto.Clone(d).(*agentv1.UsbDevice)
		d.BusId = KeptPrefix + d.BusId
		vm.Devices = append(vm.Devices, d)
	}
	return vm
}
