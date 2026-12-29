// Package devices is what osixia-atoll-agent and the interface share about the
// devices the islets may receive (ARCHITECTURE.md 10.4): their kinds, the
// kind of a USB device by its functions, what Osixia Atoll admits whatever
// the rules, and the rules that harden it, of the person or of the policy.
// The identity of a device is what it declares about itself: the rules
// prevent mistakes, not an attack.
package devices

import (
	"errors"
	"regexp"
	"slices"
	"strings"
	"unicode"
)

// Buses of the devices.
const (
	BusUSB       = "usb"
	BusBluetooth = "bluetooth"
)

// Kinds of the devices. Keyboards, mice and USB audio devices stay on the
// computer; USB cameras have a permission of their own.
const (
	KindStorage   = "storage"
	KindSmartcard = "smartcard"
	KindPrinter   = "printer"
	KindKeyboard  = "keyboard"
	KindMouse     = "mouse"
	KindNetwork   = "network"
	KindAudio     = "audio"
	KindCamera    = "camera"
	KindPhone     = "phone"
	KindComputer  = "computer"
	// KindAdapter is a host adapter on USB, such as the Bluetooth one: it
	// serves the computer.
	KindAdapter = "adapter"
	// KindDock is a device only the computer can drive, such as the chip of a
	// DisplayLink dock, lent to it by the USB VM (ARCHITECTURE.md 11.6.1):
	// it serves the computer.
	KindDock = "dock"
	// KindUPS is a UPS (WithUPS): only read, for the emergency shutdown
	// (ARCHITECTURE.md 10.3), it serves the computer. An islet could order it
	// to cut the power.
	KindUPS = "ups"
	// KindOther is an identified device of no listed kind, such as a
	// security key; KindUnknown one whose function cannot be established,
	// such as a vendor-specific device that may hide a network function.
	KindOther   = "other"
	KindUnknown = "unknown"
)

// Admitted is what Osixia Atoll admits of a kind, whatever the rules:
// toIslets, it may go to an islet; refusal, it is refused, for the
// protection of the islets (a network function would go past their
// firewall) or because nothing shows what it does. Otherwise it serves the
// computer: keyboards, mice, sound, adapters, phones and computers in
// Bluetooth, which the rules may still turn off.
func Admitted(kind string, wifi bool) (toIslets bool, refusal string) {
	switch kind {
	case KindStorage, KindSmartcard, KindPrinter, KindOther, KindCamera:
		return true, ""
	case KindKeyboard, KindMouse, KindAdapter, KindAudio, KindPhone, KindComputer, KindDock, KindUPS:
		return false, ""
	case KindNetwork:
		if wifi {
			return false, "clé Wi-Fi : non prise en charge"
		}
		return false, "carte réseau : elle se règle dans la page Réseau"
	case KindUnknown:
		return false, "type de périphérique non reconnu"
	}
	return false, "type de périphérique non pris en charge"
}

// USB interface classes.
const (
	classAudio       = 0x01
	classComm        = 0x02
	classHID         = 0x03
	classPrinter     = 0x07
	classStorage     = 0x08
	classHub         = 0x09
	classCDCData     = 0x0a
	classSmartcard   = 0x0b
	classVideo       = 0x0e
	classAudioVideo  = 0x10
	classWireless    = 0xe0
	classMisc        = 0xef
	hidKeyboardProto = 1
	hidMouseProto    = 2
)

// Interface is a function of a USB device, as its descriptors declare it.
type Interface struct{ Class, Subclass, Protocol int }

// USBKind derives the kind of a USB device from its classes. A device with
// any network function is a network device, whatever else it offers: a
// composite device is judged by its riskiest function (ARCHITECTURE.md 9).
// One that has a function nothing establishes (ParseUSB) is of an unknown
// kind where it would otherwise go to an islet; what serves the computer
// alone keeps its kind.
func USBKind(deviceClass int, interfaces []Interface) (kind string, hub bool) {
	kind, hub = knownKind(deviceClass, interfaces)
	if toIslets, _ := Admitted(kind, false); toIslets && slices.Contains(interfaces, unestablished) {
		return KindUnknown, false
	}
	return kind, hub
}

// knownKind is the kind the functions known tell.
func knownKind(deviceClass int, interfaces []Interface) (kind string, hub bool) {
	has := func(match func(Interface) bool) bool { return slices.ContainsFunc(interfaces, match) }
	class := func(c int) func(Interface) bool { return func(i Interface) bool { return i.Class == c } }
	switch {
	case deviceClass == classHub || has(class(classHub)):
		return "", true
	case len(interfaces) > 0 && !has(func(i Interface) bool { return !(i.Class == classWireless && i.Subclass == 1 && i.Protocol == 1) }):
		return KindAdapter, false // Bluetooth adapter of the computer
	case has(class(classComm)) || has(class(classCDCData)) || has(class(classWireless)) ||
		has(func(i Interface) bool { return i.Class == classMisc && i.Subclass == 4 }): // RNDIS
		return KindNetwork, false
	case has(class(classVideo)) || has(class(classAudioVideo)):
		return KindCamera, false
	case has(class(classStorage)):
		return KindStorage, false
	case has(class(classSmartcard)):
		return KindSmartcard, false
	case has(class(classPrinter)):
		return KindPrinter, false
	case has(class(classAudio)):
		return KindAudio, false
	case has(func(i Interface) bool { return i.Class == classHID && i.Protocol == hidKeyboardProto }):
		return KindKeyboard, false
	case has(func(i Interface) bool { return i.Class == classHID && i.Protocol == hidMouseProto }):
		return KindMouse, false
	case has(class(classHID)):
		// HID devices without a keyboard or mouse protocol, such as security
		// keys.
		return KindOther, false
	}
	// Vendor-specific or unknown functions, such as many Wi-Fi adapters:
	// nothing shows what they do.
	return KindUnknown, false
}

// VMUSBKind derives the kind of a device of the USB system VM: by its
// classes (USBKind), an input the VM relays to the computer, such as a touch
// screen declared as a plain HID device, as a mouse, and a device osixia-atoll-agent
// takes for a network adapter as a network device, whatever it declares.
// osixia-atoll-agent and the interface share it, so that they never tell two kinds
// of the same device.
func VMUSBKind(deviceClass int, interfaces []Interface, relayedInput, networkAdapter bool) (kind string, hub bool) {
	kind, hub = USBKind(deviceClass, interfaces)
	if hub {
		return kind, hub
	}
	if relayedInput && kind == KindOther {
		kind = KindMouse
	}
	if networkAdapter {
		kind = KindNetwork
	}
	return kind, false
}

// KindKey names a kind of a bus in Rules.Off, such as "usb/storage".
func KindKey(bus, kind string) string { return bus + "/" + kind }

// HardenedKinds lists the kinds the rules can turn off: those Osixia Atoll
// lets go to the islets, and in Bluetooth the phones and computers, which
// a computer of its own pairs freely.
var HardenedKinds = []string{
	KindKey(BusUSB, KindStorage), KindKey(BusUSB, KindSmartcard), KindKey(BusUSB, KindPrinter), KindKey(BusUSB, KindOther),
	KindKey(BusUSB, KindCamera),
	KindKey(BusBluetooth, KindOther), KindKey(BusBluetooth, KindPhone), KindKey(BusBluetooth, KindComputer),
}

// NotOffered is the refusal of a device turned off, by the black list:
// never offered to the islets.
const NotOffered = "non autorisé"

// Ref designates a device of the lists by the identity it declares: vendor,
// product and serial in USB, address in Bluetooth; ending with ":", every
// device of a model. Name, and Kind, the kind it was shown as when the rule
// was made (ShownKinds), empty when not known, are only shown.
type Ref struct {
	Bus      string `json:"bus"`
	Identity string `json:"identity"`
	Name     string `json:"name"`
	Kind     string `json:"kind,omitempty"`
}

// ShownKinds lists the kinds a device can be shown as.
var ShownKinds = []string{KindStorage, KindSmartcard, KindPrinter, KindKeyboard, KindMouse, KindNetwork, KindAudio, KindCamera,
	KindPhone, KindComputer, KindAdapter, KindDock, KindUPS, KindOther, KindUnknown, KindSecurityKey}

func (r Ref) matches(bus, identity string) bool {
	return r.Bus == bus && r.Identity != "" &&
		(r.Identity == identity || strings.HasSuffix(r.Identity, ":") && strings.HasPrefix(identity, r.Identity))
}

// Rules harden what Osixia Atoll admits, for the computer or for an islet
// (ARCHITECTURE.md 10.4): kinds turned off, by KindKey; a white list, which,
// when it holds devices of a bus, lets only them through on that bus; and a
// black list, which lets none of its devices through.
type Rules struct {
	Off   []string `json:"off"`
	Allow []Ref    `json:"allow"`
	Deny  []Ref    `json:"deny"`
}

// Reason tells why the rules refuse a device, empty when they do not.
func (r Rules) Reason(kind, bus, identity string) string {
	match := func(ref Ref) bool { return ref.matches(bus, identity) }
	if slices.ContainsFunc(r.Deny, match) {
		return NotOffered
	}
	// Other camera permissions are independent of generic USB rules and
	// lists: only the black list, a device turned off, applies to them.
	if kind == KindCamera {
		if slices.Contains(r.Off, KindKey(BusUSB, KindCamera)) {
			return "caméra désactivée"
		}
		return ""
	}
	switch {
	case slices.ContainsFunc(r.Allow, func(ref Ref) bool { return ref.Bus == bus }) && !slices.ContainsFunc(r.Allow, match):
		return "hors de la liste blanche"
	case slices.Contains(r.Off, KindKey(bus, kind)):
		return "type désactivé"
	}
	return ""
}

// The identities a list names a device by: in USB, its maker, its product
// and its serial number, a model without it; in Bluetooth, its address.
var (
	usbIdentity       = regexp.MustCompile(`^usb:[0-9a-f]{4}:[0-9a-f]{4}:`)
	bluetoothIdentity = regexp.MustCompile(`^bluetooth:[0-9A-F]{2}(:[0-9A-F]{2}){5}$`)
)

// ValidIdentity tells whether identity names a device of bus as Osixia
// Atoll does, the serial number printable and short: what a list given by
// hand or by a policy may hold.
func ValidIdentity(bus, identity string) bool {
	switch bus {
	case BusUSB:
		if !usbIdentity.MatchString(identity) {
			return false
		}
		serial := identity[len("usb:0000:0000:"):]
		return len(serial) <= 64 && !strings.ContainsFunc(serial, func(r rune) bool { return !unicode.IsPrint(r) || r == unicode.ReplacementChar })
	case BusBluetooth:
		return bluetoothIdentity.MatchString(identity)
	}
	return false
}

// maxListed bounds the devices of a list.
const maxListed = 64

// Validate bounds rules: kinds the rules can turn off, short lists of
// devices of a known bus.
func (r Rules) Validate() error {
	if len(r.Off) > len(HardenedKinds) || len(r.Allow) > maxListed || len(r.Deny) > maxListed {
		return errors.New("règles de périphériques invalides")
	}
	for _, k := range r.Off {
		if !slices.Contains(HardenedKinds, k) {
			return errors.New("règles de périphériques invalides : type")
		}
	}
	for _, ref := range slices.Concat(r.Allow, r.Deny) {
		if (ref.Bus != BusUSB && ref.Bus != BusBluetooth) || ref.Identity == "" || len(ref.Identity) > 128 || len(ref.Name) > 128 ||
			ref.Kind != "" && !slices.Contains(ShownKinds, ref.Kind) {
			return errors.New("règles de périphériques invalides : périphérique")
		}
	}
	return nil
}

// Clone copies the rules.
func (r Rules) Clone() Rules {
	return Rules{Off: slices.Clone(r.Off), Allow: slices.Clone(r.Allow), Deny: slices.Clone(r.Deny)}
}

// BluetoothKind is the kind of a Bluetooth device by the icon BlueZ derives
// from the class it declares.
func BluetoothKind(icon string) string {
	switch {
	case strings.HasPrefix(icon, "audio-"):
		return KindAudio
	case icon == "input-keyboard":
		return KindKeyboard
	case icon == "input-mouse" || icon == "input-tablet":
		return KindMouse
	case icon == "phone":
		return KindPhone
	case icon == "computer":
		return KindComputer
	}
	return KindUnknown
}

// Refusal tells why Osixia Atoll, then the rules, refuse a device, empty
// when they do not: what it never admits, then the rules for what may go
// to an islet and the kinds the computer keeps that they may turn off,
// such as phones in Bluetooth.
func (r Rules) Refusal(kind, bus, identity string, wifi bool) string {
	toIslets, refusal := Admitted(kind, wifi)
	if refusal != "" {
		return refusal
	}
	if toIslets || slices.Contains(HardenedKinds, KindKey(bus, kind)) {
		return r.Reason(kind, bus, identity)
	}
	return ""
}

// covers tells whether the ref of a list covers the device or the model
// other designates.
func (r Ref) covers(other Ref) bool { return r.matches(other.Bus, other.Identity) }

// Harden gives rules at least as strict as floor and r: the kinds turned
// off by either, the devices of both black lists; on a bus where both have
// a white list, the devices both let through, and where they let none
// through in common, those of floor, so that the result is never looser
// than floor.
func (floor Rules) Harden(r Rules) Rules {
	h := Rules{Off: slices.Concat(floor.Off, r.Off), Deny: slices.Clone(floor.Deny)}
	slices.Sort(h.Off)
	h.Off = slices.Compact(h.Off)
	for _, ref := range r.Deny {
		if !slices.ContainsFunc(h.Deny, func(d Ref) bool { return d.Bus == ref.Bus && d.Identity == ref.Identity }) {
			h.Deny = append(h.Deny, ref)
		}
	}
	for _, bus := range []string{BusUSB, BusBluetooth} {
		onBus := func(list []Ref) []Ref {
			return slices.DeleteFunc(slices.Clone(list), func(ref Ref) bool { return ref.Bus != bus })
		}
		mine, theirs := onBus(floor.Allow), onBus(r.Allow)
		switch {
		case len(theirs) == 0:
			h.Allow = append(h.Allow, mine...)
		case len(mine) == 0:
			h.Allow = append(h.Allow, theirs...)
		default:
			var both []Ref
			for _, ref := range theirs {
				if slices.ContainsFunc(mine, ref.coveredBy) {
					both = append(both, ref)
				}
			}
			for _, ref := range mine {
				if slices.ContainsFunc(theirs, ref.coveredBy) && !slices.ContainsFunc(both, func(b Ref) bool { return b.Identity == ref.Identity }) {
					both = append(both, ref)
				}
			}
			if len(both) == 0 {
				both = mine
			}
			h.Allow = append(h.Allow, both...)
		}
	}
	return h
}

func (r Ref) coveredBy(other Ref) bool { return other.covers(r) }

// Within tells whether r is at least as strict as floor: every kind floor
// turns off and every device of its black list, and on each bus where floor
// has a white list, one of r holding only devices floor lets through.
func (r Rules) Within(floor Rules) bool {
	for _, k := range floor.Off {
		if !slices.Contains(r.Off, k) {
			return false
		}
	}
	for _, d := range floor.Deny {
		if !slices.ContainsFunc(r.Deny, func(ref Ref) bool { return ref.Bus == d.Bus && ref.Identity == d.Identity }) {
			return false
		}
	}
	for _, bus := range []string{BusUSB, BusBluetooth} {
		if !slices.ContainsFunc(floor.Allow, func(ref Ref) bool { return ref.Bus == bus }) {
			continue
		}
		mine := slices.DeleteFunc(slices.Clone(r.Allow), func(ref Ref) bool { return ref.Bus != bus })
		if len(mine) == 0 {
			return false
		}
		for _, ref := range mine {
			if !slices.ContainsFunc(floor.Allow, ref.coveredBy) {
				return false
			}
		}
	}
	return true
}
