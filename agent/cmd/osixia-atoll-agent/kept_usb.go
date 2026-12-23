package main

import (
	"errors"
	"strings"
	"sync/atomic"

	"github.com/osixia/atoll/agent/internal/btvm"
	"github.com/osixia/atoll/agent/internal/usbvm"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
)

// keptInputs is, on our ISO, the admission of the keyboards and mice of the
// USB sockets the computer keeps (usbvm.RunKept, ARCHITECTURE.md 11.6.1,
// « Quels contrôleurs »), nil elsewhere.
var keptInputs atomic.Pointer[usbvm.Manager]

// keptUSB makes that admission, with the rules of the USB VM: the same
// retained keyboards, the same lock, the same answers. usb is the USB VM, nil
// without; bluetooth the Bluetooth VM of the moment. A keyboard of either,
// retained at the start or connected, takes the exception of the first
// keyboard away.
func keptUSB(usb func() *usbvm.Manager, bluetooth func() *btvm.Manager) *usbvm.Manager {
	return &usbvm.Manager{Changed: stateChanges.bump, IsletsLocked: isletsLocked,
		Used:       func(identity, name string, keyboard bool) { usbUsed(identity, name, keyboard) },
		Passes:     func() usbvm.Passing { return usbPasses() },
		BootAdmits: func(identity string) bool { return usbBootAdmit(identity) },
		LockAdmits: func(identity string) bool { return usbLockAdmit(identity) },
		OtherKeyboard: func() bool {
			if bt := bluetooth(); bt != nil && bt.KeyboardAvailable() {
				return true
			}
			return usb().RetainedAtStart()
		}}
}

// keptDevice tells whether id names a device of the sockets the computer
// keeps (usbvm.KeptPrefix) while they are followed.
func keptDevice(id string) bool {
	return strings.HasPrefix(id, usbvm.KeptPrefix) && keptInputs.Load() != nil
}

// answerKept answers, for a keyboard of the sockets the computer keeps,
// ACTION_USB_ACCEPT and ACTION_USB_REFUSE; none of their devices goes to an
// islet nor is lent.
func answerKept(r *agentv1.Request) error {
	busID := strings.TrimPrefix(r.Id, usbvm.KeptPrefix)
	switch r.Action {
	case agentv1.Action_ACTION_USB_ACCEPT:
		return keptInputs.Load().Accept(busID)
	case agentv1.Action_ACTION_USB_REFUSE:
		return keptInputs.Load().Refuse(busID)
	}
	return errors.New("Périphérique USB inconnu.")
}
