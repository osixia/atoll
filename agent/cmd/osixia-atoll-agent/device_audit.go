package main

import (
	"github.com/osixia/atoll/agent/internal/btvm"
	"github.com/osixia/atoll/agent/internal/mdmjournal"
	"github.com/osixia/atoll/contracts/devices"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
)

// The decisions of osixia-atoll-agent on the devices are written in its
// audit journal, one line each (ARCHITECTURE.md 13.2, mdmjournal.LogDevice):
// those on a device of the USB VM given to an islet or to the computer in
// agent/internal/usbvm, those the agent takes without a request on a
// Bluetooth device in btvm, the pairings of the BlueZ of the computer in
// hostbt, the others here.

// auditUSB writes a decision on d, a USB device, for target.
func auditUSB(d *agentv1.UsbDevice, target, decision, reason string) {
	mdmjournal.LogDevice(mdmjournal.DeviceDecision{Bus: devices.BusUSB, Kind: usbKind(d), Serial: d.Serial, Target: target, Decision: decision, Reason: reason})
}

// auditUSBAt is auditUSB for the device busID of the USB VM; nothing for
// one no longer there.
func auditUSBAt(usb interface{ Agent() *agentv1.UsbVm }, busID, target, decision, reason string) {
	for _, d := range usb.Agent().GetDevices() {
		if d.BusId == busID {
			auditUSB(d, target, decision, reason)
			return
		}
	}
}

// rulesReason is the reason of a refusal of d by deviceRules.refusal: what
// Osixia Atoll keeps to the computer, or the rules.
func rulesReason(d *agentv1.UsbDevice) string {
	kind := usbKind(d)
	if toIslets, _ := devices.Admitted(kind, d.WifiAdapter); toIslets || kind == devices.KindUnknown {
		return mdmjournal.ReasonRules
	}
	return mdmjournal.ReasonReserved
}

// auditBluetooth writes the decision on the Bluetooth device r names, a
// device the computer serves: decision, or the one its action tells when
// empty; nothing for an action that decides nothing, or a device the
// Bluetooth VM does not see. A Bluetooth device declares no serial number.
func auditBluetooth(bt *btvm.Manager, r *agentv1.Request, decision, reason string) {
	asked := mdmjournal.DeviceUsed
	switch {
	case r.Action == agentv1.Action_ACTION_BLUETOOTH_PAIR, r.Action == agentv1.Action_ACTION_BLUETOOTH_CONNECT && r.Enabled:
	case r.Action == agentv1.Action_ACTION_BLUETOOTH_KEYBOARD && r.Enabled:
	case r.Action == agentv1.Action_ACTION_BLUETOOTH_KEYBOARD, r.Action == agentv1.Action_ACTION_BLUETOOTH_CONNECT, r.Action == agentv1.Action_ACTION_BLUETOOTH_FORGET:
		if decision != "" {
			// Stopping is never refused.
			return
		}
		asked = mdmjournal.DeviceRefused
		if r.Action != agentv1.Action_ACTION_BLUETOOTH_KEYBOARD {
			asked = mdmjournal.DeviceRemoved
		}
	default:
		return
	}
	if decision == "" {
		decision = asked
	}
	if bt == nil {
		return
	}
	state := bt.State()
	if state.Status == nil {
		return
	}
	for _, d := range state.Status.Devices {
		if d.Address == r.Id {
			mdmjournal.LogDevice(mdmjournal.DeviceDecision{Bus: devices.BusBluetooth, Kind: devices.BluetoothKind(d.Icon),
				Target: mdmjournal.TargetComputer, Decision: decision, Reason: reason})
			return
		}
	}
}
