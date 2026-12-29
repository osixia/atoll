package usbvm

import (
	"github.com/osixia/atoll/agent/internal/mdmjournal"
	usbvmv1 "github.com/osixia/atoll/agent/internal/usbvmproto/v1"
	"github.com/osixia/atoll/contracts/devices"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
)

// auditDevice is what the audit line of a decision says of d: its kind, as
// osixia-atoll-agent and the interface tell it (devices.VMUSBKind), and the
// serial number it declares, which mdmjournal checks. The caller holds m.mu.
func (m *Manager) auditDevice(d *usbvmv1.Device) (kind, serial string) {
	interfaces := make([]devices.Interface, 0, len(d.Interfaces))
	for _, i := range d.Interfaces {
		interfaces = append(interfaces, devices.Interface{Class: int(i.Class), Subclass: int(i.Subclass), Protocol: int(i.Protocol)})
	}
	relayedInput := m.inputState(d.BusId) != agentv1.InputState_INPUT_STATE_UNSPECIFIED
	kind, hub := devices.VMUSBKind(int(d.DeviceClass), interfaces, relayedInput, IsNetworkAdapter(d))
	if hub {
		kind = devices.KindOther
	}
	kind = devices.WithUPS(kind, d.Ups)
	return kind, d.Serial
}

// audit writes the decision on the device busID of the VM in the audit
// journal (ARCHITECTURE.md 13.2); nothing for a device no longer there.
// The caller holds m.mu.
func (m *Manager) audit(busID, target, decision, reason string) {
	for _, d := range m.devices {
		if d.BusId == busID {
			kind, serial := m.auditDevice(d)
			mdmjournal.LogDevice(mdmjournal.DeviceDecision{Bus: devices.BusUSB, Kind: kind, Serial: serial, Target: target, Decision: decision, Reason: reason})
			return
		}
	}
}

// auditAdmitted writes that the keyboard or the mice of the device busID
// serve the computer without a question: present at the start, the first
// keyboard, retained, or mice alone. Once for each admission, and nothing
// for one the person gave, written with her answer. The caller holds m.mu.
func (m *Manager) auditAdmitted(busID string) {
	a := m.admission(busID)
	if a == nil || a.told || m.inputState(busID) != agentv1.InputState_INPUT_STATE_ACCEPTED || m.pointerHeld(busID) {
		return
	}
	for _, d := range m.devices {
		if d.BusId == busID {
			a.told = true
			kind, serial := m.auditDevice(d)
			mdmjournal.LogDeviceRepeated(mdmjournal.DeviceDecision{Bus: devices.BusUSB, Kind: kind, Serial: serial,
				Target: mdmjournal.TargetComputer, Decision: mdmjournal.DeviceUsed, Reason: mdmjournal.ReasonAutomatic})
			return
		}
	}
}

// auditKeyboards is auditAdmitted for the keyboards present. Mice are
// written at their first event: those announced before the keyboard of
// their device would pass for admitted alone. The caller holds m.mu.
func (m *Manager) auditKeyboards() {
	for _, d := range m.devices {
		if m.hasKeyboard(d.BusId) {
			m.auditAdmitted(d.BusId)
		}
	}
}

// auditLend writes a decision on the lending of l to the computer: the
// device of a dock, which only the computer can drive.
func auditLend(l *lending, decision, reason string) {
	mdmjournal.LogDevice(mdmjournal.DeviceDecision{Bus: devices.BusUSB, Kind: devices.KindDock, Serial: l.serial,
		Target: mdmjournal.TargetComputer, Decision: decision, Reason: reason})
}

// auditLendEnd writes the end of the lending of l, lent, for reason.
func auditLendEnd(l *lending, reason string) {
	if l.State == LendLent {
		auditLend(l, mdmjournal.DeviceRemoved, reason)
	}
}
