package usbvm

import (
	"crypto/rand"
	"crypto/subtle"
	"fmt"
	"log"
	"math/big"

	"github.com/osixia/atoll/agent/internal/mdmjournal"
	usbvmv1 "github.com/osixia/atoll/agent/internal/usbvmproto/v1"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
)

// A keyboard that waits, or was refused, is accepted when the code the
// screen shows is typed on it, six digits, without Enter: a keyboard that
// types by itself does not see the screen. This serves a desktop computer whose only
// keyboard was plugged in again, with no other device to click with. A new
// code is drawn after each wrong one; after maxCodeFailures, only a click,
// or plugging it in again, accepts it.
const (
	codeDigits      = 6
	maxCodeFailures = 5
	keyBackspace    = 14
)

// keyDigits are the digit keys of the top row and of the keypad, as the
// keys are, whatever the layout: on a French one, without Shift.
var keyDigits = map[uint32]byte{
	2: '1', 3: '2', 4: '3', 5: '4', 6: '5', 7: '6', 8: '7', 9: '8', 10: '9', 11: '0',
	79: '1', 80: '2', 81: '3', 75: '4', 76: '5', 77: '6', 71: '7', 72: '8', 73: '9', 82: '0',
}

func newCode() string {
	n, err := rand.Int(rand.Reader, big.NewInt(1_000_000))
	if err != nil {
		panic(err)
	}
	return fmt.Sprintf("%0*d", codeDigits, n)
}

// hasKeyboard tells whether the device busID has a keyboard. The caller
// holds m.mu.
func (m *Manager) hasKeyboard(busID string) bool {
	for _, in := range m.inputs {
		if in.busID == busID && in.kind == usbvmv1.InputKind_INPUT_KIND_KEYBOARD {
			return true
		}
	}
	return false
}

// codeOf is the code that accepts the keyboard busID, drawn when needed;
// empty when it is accepted, or after too many wrong codes. The caller
// holds m.mu.
func (m *Manager) codeOf(busID string) string {
	// The keyboard of a device for an islet has no code: it is never accepted.
	if m.forIslet(busID) {
		return ""
	}
	if s := m.inputState(busID); s != agentv1.InputState_INPUT_STATE_WAITING && s != agentv1.InputState_INPUT_STATE_REFUSED {
		return ""
	}
	a := m.admissions[busID]
	if a.failures >= maxCodeFailures {
		return ""
	}
	if a.code == "" {
		a.code = newCode()
	}
	return a.code
}

// typed reads the keys of a keyboard that waits, or was refused: they never
// reach the host, and only may type its code. The caller holds m.mu.
func (m *Manager) typed(busID string, events []*usbvmv1.InputEvent) {
	code := m.codeOf(busID)
	if code == "" {
		return
	}
	if m.Changed != nil {
		defer m.Changed()
	}
	a := m.admissions[busID]
	for _, e := range events {
		if e.Type != evKey || e.Value != 1 {
			continue
		}
		switch {
		case keyDigits[e.Code] != 0:
			a.typed = append(a.typed, keyDigits[e.Code])
		case e.Code == keyBackspace:
			if len(a.typed) > 0 {
				a.typed = a.typed[:len(a.typed)-1]
			}
		}
		if len(a.typed) < codeDigits {
			continue
		}
		// Each six digits are a try.
		if subtle.ConstantTimeCompare(a.typed, []byte(code)) == 1 {
			m.acceptNow(a)
			log.Printf("usbvm: keyboard %s accepted by its code (to open or unlock only: %t)", busID, a.unlockOnly)
			m.audit(busID, mdmjournal.TargetComputer, mdmjournal.DeviceUsed, mdmjournal.ReasonPerson)
			return
		}
		a.failures++
		a.code, a.typed = "", nil
		log.Printf("usbvm: keyboard %s: wrong code (%d)", busID, a.failures)
		if code = m.codeOf(busID); code == "" {
			return
		}
	}
}
