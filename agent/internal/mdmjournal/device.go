package mdmjournal

import (
	"fmt"
	"log"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/osixia/atoll/contracts/devices"
)

// The decisions of osixia-atoll-agent on a device (ARCHITECTURE.md 13.2):
// given to an islet or to the computer, refused, or taken back. The MDM is
// given the first two (ARCHITECTURE.md 7.3).
const (
	DeviceUsed    = "used"
	DeviceRefused = "refused"
	DeviceRemoved = "removed"
)

// TargetComputer is the target of a device the computer serves itself: a
// keyboard, a dock, a Bluetooth device.
const TargetComputer = "computer"

// The reasons of a decision, a closed list.
const (
	// The person asked it: a click, the code of a keyboard typed.
	ReasonPerson = "person"
	// Without question: the policy says always, the person chose not to be
	// asked again, the first keyboard of the start.
	ReasonAutomatic = "automatic"
	// The rules of the devices, or the policy.
	ReasonRules = "rules"
	// The access to its kind turned off on the computer.
	ReasonAccessOff = "access-off"
	// Taken back by osixia-atoll-agent: its rules, its access or its islet
	// changed.
	ReasonRevoked = "revoked"
	// The computer locked, or the space of the person closed.
	ReasonLocked = "locked"
	// The device or its islet is no longer there.
	ReasonUnplugged    = "unplugged"
	ReasonIsletStopped = "islet-stopped"
	// osixia-atoll-agent or the USB VM stops.
	ReasonStopped = "stopped"
	// The computer keeps it: an adapter, a network, a sound card, the
	// security key that opens the space, a device only for an islet.
	ReasonReserved = "reserved"
	// Used elsewhere already: lent to the computer, in another islet.
	ReasonBusy = "busy"
	// It failed.
	ReasonFailed = "failed"
)

var (
	deviceDecisions = []string{DeviceUsed, DeviceRefused, DeviceRemoved}
	deviceReasons   = []string{ReasonPerson, ReasonAutomatic, ReasonRules, ReasonAccessOff, ReasonRevoked, ReasonLocked,
		ReasonUnplugged, ReasonIsletStopped, ReasonStopped, ReasonReserved, ReasonBusy, ReasonFailed}
	deviceKinds = []string{devices.KindStorage, devices.KindSmartcard, devices.KindPrinter, devices.KindKeyboard,
		devices.KindMouse, devices.KindNetwork, devices.KindAudio, devices.KindCamera, devices.KindPhone,
		devices.KindComputer, devices.KindAdapter, devices.KindDock, devices.KindUPS, devices.KindOther, devices.KindUnknown, devices.KindUnreadable}
)

// MaxSerial bounds a serial number, in characters: that of a USB string
// descriptor.
const MaxSerial = 126

// serial is a serial number the MDM can show without anything of the
// device passing for something else: printable ASCII characters, without
// space nor quote, MaxSerial at most.
var serial = regexp.MustCompile(`^[\x21\x23-\x7e]{1,126}$`)

// DeviceDecision is one decision of osixia-atoll-agent on a device, as its
// audit line says it.
type DeviceDecision struct {
	// Bus is devices.BusUSB or devices.BusBluetooth; Kind, a kind of
	// contracts/devices.
	Bus, Kind string
	// Serial is the serial number the device declares, as the agent knows
	// it: from a device, never trusted.
	Serial string
	// Target is the islet, by its identifier, or TargetComputer.
	Target string
	// Decision and Reason, of the lists above.
	Decision, Reason string
}

// Line is the audit line of d: « device » then key=value, the closed
// values as words, the others quoted; a value out of its list or pattern
// is said « unknown », or left out for the serial number and the target.
// Nothing of the device but its kind and its serial number checked: no
// name, no make, nothing that could break the line.
func (d DeviceDecision) Line() string {
	closed := func(list []string, s string) string {
		if slices.Contains(list, s) {
			return s
		}
		return "unknown"
	}
	var b strings.Builder
	fmt.Fprintf(&b, "device bus=%s kind=%s", closed([]string{devices.BusUSB, devices.BusBluetooth}, d.Bus), closed(deviceKinds, d.Kind))
	if s := strings.TrimSpace(d.Serial); serial.MatchString(s) {
		fmt.Fprintf(&b, " serial=%q", s)
	}
	if d.Target == TargetComputer || isletID.MatchString(d.Target) {
		fmt.Fprintf(&b, " target=%q", d.Target)
	}
	fmt.Fprintf(&b, " decision=%s reason=%s", closed(deviceDecisions, d.Decision), closed(deviceReasons, d.Reason))
	return b.String()
}

// ValidIslet tells whether id may be written in an audit line as that of
// an islet.
func ValidIslet(id string) bool { return isletID.MatchString(id) }

// LogDevice writes the audit line of d in the journal of osixia-atoll-agent.
func LogDevice(d DeviceDecision) { log.Print(d.Line()) }

// maxSerials bounds the serial numbers LogDeviceRepeated writes within
// serialWindow, moved by tests.
const maxSerials = 64

var serialWindow = time.Hour

var serials struct {
	sync.Mutex
	since time.Time
	lines map[string]bool
}

// LogDeviceRepeated is LogDevice for a decision a device can bring about
// again by itself, plugged in or connecting: the same line is grouped by
// the minute (LogRepeated), and a device that changes its serial number
// each time is written without it past maxSerials, so that its lines are
// grouped too.
func LogDeviceRepeated(d DeviceDecision) {
	line := d.Line()
	serials.Lock()
	if now := time.Now(); serials.lines == nil || now.Sub(serials.since) >= serialWindow {
		serials.since, serials.lines = now, map[string]bool{}
	}
	switch {
	case d.Serial == "" || serials.lines[line]:
	case len(serials.lines) < maxSerials:
		serials.lines[line] = true
	default:
		d.Serial = ""
		line = d.Line()
	}
	serials.Unlock()
	LogRepeated(line)
}

// The patterns of the fields of a device line the MDM is given: the bus,
// the kind, the serial number, and the decisions it is told
// (ARCHITECTURE.md 7.3); the target and the reason stay on the computer.
var (
	deviceBus      = regexp.MustCompile(`^(usb|bluetooth)$`)
	deviceKind     = regexp.MustCompile(`^(` + strings.Join(deviceKinds, "|") + `)$`)
	deviceDecision = regexp.MustCompile(`^(used|refused)$`)
)
