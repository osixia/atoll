package btvm

import (
	"maps"
	"time"

	usbvmv1 "github.com/osixia/atoll/agent/internal/usbvmproto/v1"
	"github.com/osixia/atoll/contracts/devices"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
)

// The keyboards and mice in use that a start again of the VM for another
// person cut (renewLocked), told to the person until they come back
// (ARCHITECTURE.md 11.6.4, « Changement de personne »). ReturningLate after
// the cut, the person is asked to wake them; ReturningEnd after it, nothing
// more is said: turned off or away, they come back as any other device.
var (
	ReturningLate = 15 * time.Second
	ReturningEnd  = 2 * time.Minute
)

// Returning is what is told of them.
type Returning struct{ Keyboard, Mouse, Late bool }

// returning follows them: by address, the kind of input that tells each is
// back.
type returning struct {
	devices   map[string]usbvmv1.InputKind
	late      bool
	wake, end *time.Timer
}

// cutLocked notes the keyboards and mice in use before the VM goes, beside
// those a previous cut still waits for, and counts the time again. The
// caller holds m.mu.
func (m *Manager) cutLocked() {
	cut := map[string]usbvmv1.InputKind{}
	if m.returning != nil {
		maps.Copy(cut, m.returning.devices)
	}
	for _, in := range m.inputs {
		if in.kind == usbvmv1.InputKind_INPUT_KIND_TOUCH || m.inputState(in.address) != agentv1.InputState_INPUT_STATE_ACCEPTED {
			continue
		}
		// A keyboard with a touchpad is a keyboard; a mouse whose buttons
		// also type stays a mouse, as its class says.
		if in.kind == usbvmv1.InputKind_INPUT_KIND_KEYBOARD && devices.BluetoothKind(iconOf(in.address, m.status)) != devices.KindMouse {
			cut[in.address] = in.kind
		} else if _, noted := cut[in.address]; !noted {
			cut[in.address] = usbvmv1.InputKind_INPUT_KIND_MOUSE
		}
	}
	m.stopReturningLocked()
	if len(cut) == 0 {
		return
	}
	r := &returning{devices: cut}
	after := func(d time.Duration, change func()) *time.Timer {
		return time.AfterFunc(d, func() {
			m.mu.Lock()
			current := m.returning == r
			if current {
				change()
			}
			m.mu.Unlock()
			if current && m.Changed != nil {
				m.Changed()
			}
		})
	}
	r.wake = after(ReturningLate, func() { r.late = true })
	r.end = after(ReturningEnd, m.stopReturningLocked)
	m.returning = r
}

// cameBackLocked no longer waits for the device address once its input of
// kind arrived, and tells whether it did. The caller holds m.mu.
func (m *Manager) cameBackLocked(address string, kind usbvmv1.InputKind) bool {
	if m.renew || m.returning == nil || m.returning.devices[address] != kind {
		return false
	}
	return m.notReturningLocked(address)
}

// notReturningLocked no longer waits for the device address, and tells
// whether it did. The caller holds m.mu.
func (m *Manager) notReturningLocked(address string) bool {
	if m.returning == nil {
		return false
	}
	if _, waited := m.returning.devices[address]; !waited {
		return false
	}
	delete(m.returning.devices, address)
	if len(m.returning.devices) == 0 {
		m.stopReturningLocked()
	}
	return true
}

func (m *Manager) stopReturningLocked() {
	if m.returning == nil {
		return
	}
	m.returning.wake.Stop()
	m.returning.end.Stop()
	m.returning = nil
}

// returningLocked is what is told now: nothing while the Bluetooth is off,
// without adapter or failing, which is said otherwise, nor of a device the
// rules refuse. The caller holds m.mu.
func (m *Manager) returningLocked() Returning {
	if m.returning == nil || !m.enabled || m.forbidden || !m.adapter || m.failed {
		return Returning{}
	}
	var r Returning
	for address, kind := range m.returning.devices {
		if m.refused(address, m.status) {
			continue
		}
		if kind == usbvmv1.InputKind_INPUT_KIND_KEYBOARD {
			r.Keyboard = true
		} else {
			r.Mouse = true
		}
	}
	r.Late = m.returning.late && (r.Keyboard || r.Mouse)
	return r
}
