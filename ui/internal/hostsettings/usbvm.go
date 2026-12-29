package hostsettings

import (
	"github.com/osixia/atoll/contracts/devices"

	"fmt"
	"slices"
	"strings"

	"github.com/osixia/atoll/ui/internal/settings"
)

// VMDevice is a USB device of the USB system VM, as it declares itself
// (ARCHITECTURE.md 11.6.1).
type VMDevice struct {
	BusID           string
	Vendor, Product uint16
	Name, Serial    string
	DeviceClass     int
	Interfaces      []USBInterface
	// Network: the agent takes it for a network adapter, which no environment
	// gets; WiFi: for one of Wi-Fi, which stays idle.
	Network, WiFi bool
	// Input is whether its keyboards, mice and touch screens reach the host:
	// "accepted", "waiting" for a keyboard plugged in during the session,
	// "refused", or empty without any.
	Input string
	// Code is the code that accepts such a keyboard, typed on it.
	Code string
	// Typed are the digits typed on it so far, Failures the wrong codes.
	Typed    string
	Failures int
	// Lend is where its lending to the computer stands, LendReason why it is
	// refused or failed (settings.Device.Lend); LendRemembered: lent without
	// question, as LendIdentity, kept by osixia-atoll-agent.
	Lend, LendReason string
	LendRemembered   bool
	LendIdentity     string
	// Streaming: a camera given to an environment that sends it images now
	// (ARCHITECTURE.md 10.7).
	Streaming bool
	// SecurityKey: it has the FIDO function of a security key.
	SecurityKey bool
	// UPS: it has the function of a UPS (devices.WithUPS).
	UPS bool
}

// USBInterface is a function of a USB device, as its descriptors declare it.
type USBInterface struct{ Class, Subclass, Protocol int }

// USBVM is the USB system VM: its devices, and in development, while the
// host keeps its controllers (ARCHITECTURE.md 11.6.5), the host devices it
// reserves, as "vendor:product" in hexadecimal, even while it starts again.
type USBVM struct {
	Devices  []VMDevice
	Reserved []string
}

// withVM adds to the USB devices of the host those of the USB system VM,
// which go to the environments through it: nothing tells them apart for the
// person. While the host keeps its controllers (ARCHITECTURE.md 11.6.5), it
// still sees a device it gave to the VM, or reserves for it: that copy is
// left out, never routed to an environment by the host.
func withVM(usb []item, vm USBVM) []item {
	var held []item
	identities := map[string]bool{}
	for _, d := range vm.Devices {
		interfaces := make([]devices.Interface, len(d.Interfaces))
		for i, it := range d.Interfaces {
			interfaces[i] = devices.Interface{Class: it.Class, Subclass: it.Subclass, Protocol: it.Protocol}
		}
		// As osixia-atoll-agent tells it: a network adapter by its decision, by more
		// than what its functions tell (contracts/devices).
		kind, hub := devices.VMUSBKind(d.DeviceClass, interfaces, d.Input != "", d.Network || d.WiFi)
		if hub {
			continue
		}
		kind = devices.WithUPS(kind, d.UPS)
		// Lent to the computer, a dock serves it, its network included.
		if d.Lend != "" {
			kind = settings.KindDock
		}
		vendor, product := fmt.Sprintf("%04x", d.Vendor), fmt.Sprintf("%04x", d.Product)
		identity := strings.Join([]string{"usb", vendor, product, d.Serial}, ":")
		identities[identity] = true
		shown := devices.ShownKind(kind, d.SecurityKey)
		name, announced := usbNames(shown, d.Name)
		held = append(held, item{ID: "usbvm-" + d.BusID, Identity: identity, Name: name, Announced: announced, Kind: kind, SecurityKey: shown == settings.KindSecurityKey, Bus: settings.BusUSB,
			Paired: true, Connected: true, Address: settings.USBAddress{VM: d.BusID}, Input: d.Input, Code: d.Code, Typed: d.Typed, Failures: d.Failures, WiFi: d.WiFi, Lend: d.Lend, LendReason: d.LendReason,
			LendRemembered: d.LendRemembered, LendIdentity: d.LendIdentity, Streaming: d.Streaming})
	}
	usb = slices.DeleteFunc(slices.Clone(usb), func(it item) bool {
		return identities[it.Identity] || slices.ContainsFunc(vm.Reserved, func(r string) bool { return strings.HasPrefix(it.Identity, "usb:"+r+":") })
	})
	return append(usb, held...)
}

// keepFIDO keeps shown as a security key one of the computer an islet took:
// the same plug, whose FIDO function the kernel no longer reads.
func (h *Host) keepFIDO(usb []item) {
	h.mu.Lock()
	defer h.mu.Unlock()
	seen := map[string]settings.USBAddress{}
	for i := range usb {
		it := &usb[i]
		if at, ok := h.fido[it.ID]; !it.SecurityKey && ok && at == it.Address && devices.ShownKind(it.Kind, true) == settings.KindSecurityKey {
			it.SecurityKey = true
			it.Name = settings.TypeName(it.Bus, settings.KindSecurityKey)
		}
		if it.SecurityKey {
			seen[it.ID] = it.Address
		}
	}
	h.fido = seen
}

// scanUSB lists the USB devices of the host and those of the USB system VM.
func (h *Host) scanUSB() ([]item, error) {
	usb, err := scanUSB(h.usbRoot)
	if err == nil {
		h.keepFIDO(usb)
	}
	if h.USBVM == nil {
		return usb, err
	}
	return withVM(usb, h.USBVM()), err
}
