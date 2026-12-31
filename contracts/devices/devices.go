// Package devices is what osixia-atoll-agent and the interface share about the
// devices the islets may receive (ARCHITECTURE.md 10.4): their kinds, the
// kind of a USB device by its functions, what Osixia Atoll admits whatever
// the rules, and the rules of the policy and of the person.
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
	// KindUnreadable is a device whose descriptors cannot be read: unlike an
	// unknown one, no rule lets it in.
	KindUnreadable = "unreadable"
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
		return false, NotRecognized
	case KindUnreadable:
		return false, "périphérique illisible"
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
// kind where it would otherwise go to an islet, and one whose descriptors
// cannot be read (USBFunctions) unreadable; what serves the computer alone
// keeps its kind.
func USBKind(deviceClass int, interfaces []Interface) (kind string, hub bool) {
	kind, hub = knownKind(deviceClass, interfaces)
	toIslets, _ := Admitted(kind, false)
	switch {
	case hub:
	case (toIslets || kind == KindUnknown) && slices.Contains(interfaces, unreadable):
		return KindUnreadable, false
	case toIslets && slices.Contains(interfaces, unestablished):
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

// HardenedKinds lists the kinds a rule can name: those Osixia Atoll lets go
// to the islets, and in Bluetooth the phones and computers, which a computer
// of its own pairs freely.
var HardenedKinds = []string{
	KindKey(BusUSB, KindStorage), KindKey(BusUSB, KindSmartcard), KindKey(BusUSB, KindPrinter), KindKey(BusUSB, KindOther),
	KindKey(BusUSB, KindCamera),
	KindKey(BusBluetooth, KindOther), KindKey(BusBluetooth, KindPhone), KindKey(BusBluetooth, KindComputer),
}

// Refusals of the rules. NotOffered is that of a device or of its model,
// KindOff that of its kind, NotRecognized that of a device of an unknown
// kind the policy does not let in.
const (
	NotOffered    = "non autorisé"
	KindOff       = "type bloqué"
	NotRecognized = "type de périphérique non reconnu"
)

// Rule lets in, or blocks, what it names (ARCHITECTURE.md 10.4): with an
// Identity, the device that declares it, vendor, product and serial in USB,
// address in Bluetooth, or, ending with ":", every device of a model; Name,
// and Kind, the kind it was shown as when the rule was made (ShownKinds),
// empty when not known, are then only shown. Without one, every device of
// Kind (HardenedKinds).
type Rule struct {
	Bus      string `json:"bus"`
	Identity string `json:"identity,omitempty"`
	Name     string `json:"name,omitempty"`
	Kind     string `json:"kind,omitempty"`
	Allowed  bool   `json:"allowed"`
}

// ShownKinds lists the kinds a device can be shown as.
var ShownKinds = []string{KindStorage, KindSmartcard, KindPrinter, KindKeyboard, KindMouse, KindNetwork, KindAudio, KindCamera,
	KindPhone, KindComputer, KindAdapter, KindDock, KindUPS, KindOther, KindUnknown, KindUnreadable, KindSecurityKey}

// Rules are the rules of a place, every islet or one. No two name the same.
type Rules []Rule

// target is what a rule names.
func (r Rule) target() string {
	if r.Identity != "" {
		return r.Bus + "=" + r.Identity
	}
	return KindKey(r.Bus, r.Kind)
}

// find gives the most precise rule for a device: its own, that of its model,
// that of its kind; nil without.
func (r Rules) find(kind, bus, identity string) *Rule {
	var model, ofKind *Rule
	for i := range r {
		rule := &r[i]
		switch {
		case rule.Bus != bus:
		case rule.Identity == "":
			if rule.Kind == kind {
				ofKind = rule
			}
		case rule.Identity == identity:
			return rule
		case strings.HasSuffix(rule.Identity, ":") && strings.HasPrefix(identity, rule.Identity):
			model = rule
		}
	}
	if model != nil {
		return model
	}
	return ofKind
}

// Places are the rules of one side, the policy or the person: those of every
// islet, and those of the islet considered, which come first.
type Places struct{ All, Islet Rules }

func (p Places) find(kind, bus, identity string) *Rule {
	if rule := p.Islet.find(kind, bus, identity); rule != nil {
		return rule
	}
	return p.All.find(kind, bus, identity)
}

// Refusal tells why a device is refused, empty when it is not: what Osixia
// Atoll never admits, then the policy, then the person, who only blocks
// more. The policy alone lets in a device of an unknown kind, by its model
// or itself.
func Refusal(policy, person Places, kind, bus, identity string, wifi bool) string {
	given := policy.find(kind, bus, identity)
	toIslets, refusal := Admitted(kind, wifi)
	if kind == KindUnknown && bus == BusUSB && given != nil && given.Identity != "" && given.Allowed {
		toIslets, refusal = true, ""
	}
	if refusal != "" {
		return refusal
	}
	if !toIslets && !slices.Contains(HardenedKinds, KindKey(bus, kind)) {
		return ""
	}
	for _, rule := range []*Rule{given, person.find(kind, bus, identity)} {
		switch {
		case rule == nil || rule.Allowed:
		case rule.Identity != "":
			return NotOffered
		default:
			return KindOff
		}
	}
	return ""
}

// ToIslet tells why a device may not go to an islet, empty when it may:
// Refusal, then what serves the computer alone.
func ToIslet(policy, person Places, kind, bus, identity string, wifi bool) string {
	if refusal := Refusal(policy, person, kind, bus, identity, wifi); refusal != "" {
		return refusal
	}
	if toIslets, _ := Admitted(kind, wifi); !toIslets && kind != KindUnknown {
		return "il reste à l’ordinateur"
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

// maxRules bounds the rules of a place.
const maxRules = 128

var errRules = errors.New("règles de périphériques invalides")

// Validate bounds rules: few, each of a kind a rule can name or of a valid
// identity, no two of the same.
func (r Rules) Validate() error {
	if len(r) > maxRules {
		return errRules
	}
	seen := map[string]bool{}
	for _, rule := range r {
		switch {
		case rule.Identity == "" && (rule.Name != "" || !slices.Contains(HardenedKinds, KindKey(rule.Bus, rule.Kind))),
			rule.Identity != "" && !ValidIdentity(rule.Bus, rule.Identity),
			len(rule.Name) > 128,
			rule.Identity != "" && rule.Kind != "" && !slices.Contains(ShownKinds, rule.Kind),
			seen[rule.target()]:
			return errRules
		}
		seen[rule.target()] = true
	}
	return nil
}

// With gives the rules with rule in the place of the one that names the
// same, if any; Without, without it.
func (r Rules) With(rule Rule) Rules { return append(r.Without(rule), rule) }

func (r Rules) Without(rule Rule) Rules {
	return slices.DeleteFunc(slices.Clone(r), func(o Rule) bool { return o.target() == rule.target() })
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
