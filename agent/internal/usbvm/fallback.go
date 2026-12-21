package usbvm

import (
	"context"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// The VM is failing when it stops before stable, failures times in a row
// (ARCHITECTURE.md 11.6.1).
const (
	stable         = time.Minute
	failures       = 3
	authorizeEvery = 500 * time.Millisecond
)

// authorizeFor is how long the fallback authorizes the keyboards and mice
// the host finds, the hubs of a dock taking time to show theirs; a variable
// for the tests.
var authorizeFor = 15 * time.Second

// Paths of sysfs; variables for the tests.
var (
	authorizedDefault = "/sys/module/usbcore/parameters/authorized_default"
	pciDevices        = "/sys/bus/pci/devices"
	// driversProbe binds an interface authorized after its device was
	// configured, which the kernel does not bind by itself.
	driversProbe = "/sys/bus/usb/drivers_probe"
)

// guard keeps the host from driving the USB devices of a controller the VM
// stops holding: libvirt gives it back to the host whenever the VM stops,
// and a key or a keyboard plugged in would then be driven by the host.
// Devices are no longer authorized by default; the fallback alone
// authorizes some. Without controllers given to the VM, in development
// (ARCHITECTURE.md 11.6.5), the host drives its controllers and authorizes
// its devices again.
// Every authorization batch is serialized with a new capture. A stale task
// cannot authorize even one interface after guard has completed.
var admissionGeneration struct {
	sync.Mutex
	epoch uint64
}

func (m *Manager) guard() error {
	admissionGeneration.Lock()
	defer admissionGeneration.Unlock()
	admissionGeneration.epoch++
	value := "0"
	if len(m.Config.Controllers) == 0 {
		if read(authorizedDefault) != "0" {
			return nil
		}
		value = "1"
	}
	if err := writeFile(authorizedDefault, []byte(value), 0); err != nil {
		return err
	}
	if read(authorizedDefault) != value {
		return fmt.Errorf("USB default authorization not applied")
	}
	return nil
}

// Fallback tells whether the VM failed and the host took back its
// controllers, for its keyboards and mice only.
func (m *Manager) Fallback() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.fallback
}

// fallBack gives the controllers back to the host, which drives the
// HID and hub interfaces detected during authorizeFor (ARCHITECTURE.md
// 11.6.1). A new keyboard can appear during that time too. The VM is destroyed,
// libvirt then gives the controllers back.
func (m *Manager) fallBack(ctx context.Context) error {
	m.detachAll()
	if err := m.Stop(ctx); err != nil {
		return err
	}
	log.Printf("usbvm: the VM failed %d times: the host takes back its keyboards and mice", failures)
	ReleaseControllers()
	m.mu.Lock()
	m.fallback = true
	m.mu.Unlock()
	for end := time.Now().Add(authorizeFor); time.Now().Before(end) && ctx.Err() == nil; time.Sleep(authorizeEvery) {
		for _, c := range m.Config.Controllers {
			authorizeInput(c)
		}
	}
	return nil
}

// A device may expose more than a keyboard. Never authorize it until
// the kernel confirms that its new interfaces will start disabled.
func restrictBus(bus string) bool {
	path := filepath.Join(bus, "interface_authorized_default")
	if read(path) == "0" {
		return true
	}
	if err := writeFile(path, []byte("0"), 0); err != nil {
		log.Printf("usbvm: cannot restrict %s: %v", bus, err)
		return false
	}
	if read(path) != "0" {
		log.Printf("usbvm: interface restriction not applied on %s", bus)
		return false
	}
	return true
}

// authorizeInput authorizes, on the buses of the controller c, the hubs and
// the keyboards and mice: devices are authorized with their interfaces
// unauthorized, then only their HID and hub interfaces.
func authorizeInput(c Controller) {
	buses, _ := filepath.Glob(filepath.Join(pciDevices, c.String(), "usb*"))
	for _, bus := range buses {
		if !restrictBus(bus) {
			continue
		}
		_ = filepath.WalkDir(bus, func(path string, d os.DirEntry, err error) error {
			if err != nil || path == bus {
				return nil
			}
			// Devices and interfaces are directories; links and files are not
			// skipped with SkipDir, which would skip their siblings.
			if !d.IsDir() {
				return nil
			}
			name := filepath.Base(path)
			switch {
			case ValidBusID(name):
				if read(filepath.Join(path, "authorized")) == "0" {
					write(filepath.Join(path, "authorized"), "1")
				}
			case strings.Contains(name, ":") && ValidBusID(strings.SplitN(name, ":", 2)[0]):
				class := read(filepath.Join(path, "bInterfaceClass"))
				if (class == "03" || class == "09") && read(filepath.Join(path, "authorized")) == "0" {
					write(filepath.Join(path, "authorized"), "1")
					write(driversProbe, name)
				}
				return filepath.SkipDir
			default:
				// Only the device tree: not drivers, power or ports.
				return filepath.SkipDir
			}
			return nil
		})
	}
}

func read(path string) string {
	b, _ := os.ReadFile(path)
	return strings.TrimSpace(string(b))
}

// writeFile writes to sysfs; a variable for the tests, which follow the
// order of the writes.
var writeFile = os.WriteFile

func write(path, value string) {
	if err := writeFile(path, []byte(value), 0); err != nil && !os.IsNotExist(err) {
		log.Printf("usbvm: %s: %v", path, err)
	}
}

// Release gives the controllers back to the computer for all its USB
// devices once the caller has confirmed the VM is stopped. The returned
// function authorizes devices the computer finds again under its controllers.
func (m *Manager) Release() (after func(ctx context.Context), err error) {
	admissionGeneration.Lock()
	admissionGeneration.epoch++
	epoch := admissionGeneration.epoch
	err = writeFile(authorizedDefault, []byte("1"), 0)
	ReleaseControllers()
	if err == nil && read(authorizedDefault) != "1" {
		err = fmt.Errorf("USB default authorization not restored")
	}
	admissionGeneration.Unlock()
	if err != nil {
		return nil, err
	}
	return func(ctx context.Context) {
		for end := time.Now().Add(authorizeFor); time.Now().Before(end) && ctx.Err() == nil; {
			admissionGeneration.Lock()
			if admissionGeneration.epoch != epoch {
				admissionGeneration.Unlock()
				return
			}
			ReleasePorts()
			for _, c := range m.Config.Controllers {
				authorizeAll(c)
			}
			admissionGeneration.Unlock()
			select {
			case <-ctx.Done():
				return
			case <-time.After(authorizeEvery):
			}
		}
	}, nil
}

// authorizeAll authorizes every device and interface on the buses of the
// controller c, as the computer does by default without the VM.
func authorizeAll(c Controller) {
	buses, _ := filepath.Glob(filepath.Join(pciDevices, c.String(), "usb*"))
	for _, bus := range buses {
		write(filepath.Join(bus, "interface_authorized_default"), "1")
		_ = filepath.WalkDir(bus, func(path string, d os.DirEntry, err error) error {
			if err != nil || path == bus || !d.IsDir() {
				return nil
			}
			name := filepath.Base(path)
			switch {
			case ValidBusID(name):
				if read(filepath.Join(path, "authorized")) == "0" {
					write(filepath.Join(path, "authorized"), "1")
				}
			case strings.Contains(name, ":") && ValidBusID(strings.SplitN(name, ":", 2)[0]):
				if read(filepath.Join(path, "authorized")) == "0" {
					write(filepath.Join(path, "authorized"), "1")
					write(driversProbe, name)
				}
				return filepath.SkipDir
			default:
				return filepath.SkipDir
			}
			return nil
		})
	}
}

// AuthorizeComputer authorizes again, by default too, every USB device of
// the computer and their interfaces: the computer holds its USB, which a USB
// VM stopped with osixia-atoll-agent before left unauthorized (ARCHITECTURE.md
// 11.6.5). For an added session only, never on the ISO. Twice at once: a
// device authorized shows its interfaces then. Then again in the background
// for authorizeFor: libvirt gives the controllers of a VM stopped just before
// back while osixia-atoll-agent starts, and their devices, found one after the other,
// came unauthorized after these two (the Bluetooth adapter, seen on the development laptop,
// with which the controller and the USB VM were no longer found). The PCIe
// ports of its Thunderbolt controllers are given back too (ReleasePorts).
func AuthorizeComputer() {
	admissionGeneration.Lock()
	admissionGeneration.epoch++
	epoch := admissionGeneration.epoch
	if read(authorizedDefault) == "0" {
		write(authorizedDefault, "1")
	}
	retryPorts := ReleasePorts() != nil
	devices, probe, until := usbDevices, driversProbe, time.Now().Add(authorizeFor)
	authorizeComputer(devices, probe)
	admissionGeneration.Unlock()
	go func() {
		for time.Now().Before(until) {
			time.Sleep(authorizeEvery)
			admissionGeneration.Lock()
			if admissionGeneration.epoch != epoch {
				admissionGeneration.Unlock()
				return
			}
			if retryPorts {
				retryPorts = ReleasePorts() != nil
			}
			authorizeComputer(devices, probe)
			admissionGeneration.Unlock()
		}
	}()
}

// AuthorizeInputs authorizes, for authorizeFor, the keyboards, mice and hubs
// of the computer alone, while osixia-atoll-agent starts with its USB promised to
// the VM (ARCHITECTURE.md 11.6.5): after a restart of osixia-atoll-agent, libvirt
// gives the controllers back to the computer, their devices unauthorized,
// until the VM takes them again, some seconds later. Authorizing them all,
// as AuthorizeComputer, gave the computer the keys, the network card of a
// dock and the webcam meanwhile (18 novembre 2026); none, it was left without
// keyboard, up to a minute in the ordinary session of the Linux. The
// fallback rule (authorizeInput), on every controller.
func AuthorizeInputs() {
	admissionGeneration.Lock()
	admissionGeneration.epoch++
	epoch := admissionGeneration.epoch
	devices, probe, until := usbDevices, driversProbe, time.Now().Add(authorizeFor)
	authorizeInputs(devices, probe)
	admissionGeneration.Unlock()
	go func() {
		for time.Now().Before(until) {
			time.Sleep(authorizeEvery)
			admissionGeneration.Lock()
			if admissionGeneration.epoch != epoch {
				admissionGeneration.Unlock()
				return
			}
			authorizeInputs(devices, probe)
			admissionGeneration.Unlock()
		}
	}()
}

func authorizeInputs(usbDevices, driversProbe string) {
	for range 2 {
		entries, _ := os.ReadDir(usbDevices)
		// The buses first: a device authorized while its bus still
		// authorized interfaces by default got them all, its webcam driven
		// by the computer (usb5 comes after 5-1 in the names).
		restricted := make(map[string]bool)
		for _, e := range entries {
			if id, ok := strings.CutPrefix(e.Name(), "usb"); ok {
				restricted[id] = restrictBus(filepath.Join(usbDevices, e.Name()))
			}
		}
		for _, e := range entries {
			name := e.Name()
			bus, _, ok := strings.Cut(name, "-")
			if !ok || !restricted[bus] {
				continue
			}
			path := filepath.Join(usbDevices, name)
			if read(filepath.Join(path, "authorized")) != "0" {
				continue
			}
			switch {
			case ValidBusID(name):
				write(filepath.Join(path, "authorized"), "1")
			case strings.Contains(name, ":") && ValidBusID(strings.SplitN(name, ":", 2)[0]):
				if class := read(filepath.Join(path, "bInterfaceClass")); class == "03" || class == "09" {
					write(filepath.Join(path, "authorized"), "1")
					write(driversProbe, name)
				}
			}
		}
	}
}

func authorizeComputer(usbDevices, driversProbe string) {
	for range 2 {
		entries, _ := os.ReadDir(usbDevices)
		for _, e := range entries {
			name := e.Name()
			path := filepath.Join(usbDevices, name)
			device := ValidBusID(name) || strings.HasPrefix(name, "usb")
			if strings.HasPrefix(name, "usb") && read(filepath.Join(path, "interface_authorized_default")) == "0" {
				write(filepath.Join(path, "interface_authorized_default"), "1")
			}
			if read(filepath.Join(path, "authorized")) != "0" {
				continue
			}
			switch {
			case device:
				write(filepath.Join(path, "authorized"), "1")
			case strings.Contains(name, ":") && ValidBusID(strings.SplitN(name, ":", 2)[0]):
				write(filepath.Join(path, "authorized"), "1")
				write(driversProbe, name)
			}
		}
	}
}
