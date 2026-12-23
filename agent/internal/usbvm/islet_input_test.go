package usbvm

import (
	"testing"

	usbvmv1 "github.com/osixia/atoll/agent/internal/usbvmproto/v1"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
)

// securityKey is a security key: a keyboard, FIDO and a smartcard reader.
func securityKey(busID string) *usbvmv1.Device {
	return &usbvmv1.Device{BusId: busID, VendorId: 0x1050, ProductId: 0x0407,
		Interfaces: []*usbvmv1.Interface{{Class: 0x03, Subclass: 1, Protocol: 1}, {Class: 0x03}, {Class: 0x0b}}}
}

// The keyboard of a device for an islet never types on the host: not
// accepted at the start, without code, refused when asked, and its keys,
// its code typed included, never replayed.
func TestKeyboardOfIsletDeviceNeverTypes(t *testing.T) {
	for _, atStart := range []bool{true, false} {
		replayed := 0
		m := &Manager{Passes: allPass, newInput: func(usbvmv1.InputKind, []*usbvmv1.AbsAxis, func(uint32)) (replayer, error) {
			return fakeReplay{&replayed}, nil
		}}
		wait := fakeClock(m)
		if atStart {
			m.set(true, []*usbvmv1.Device{securityKey("1-2")})
			wait(bootCalm)
		} else {
			m.set(true, nil)
			wait(bootCalm)
			m.set(true, []*usbvmv1.Device{securityKey("1-2")})
		}
		if err := m.input(announce(5, "1-2", usbvmv1.InputKind_INPUT_KIND_KEYBOARD)); err != nil {
			t.Fatal(err)
		}
		m.mu.Lock()
		state, code := m.inputState("1-2"), m.codeOf("1-2")
		m.mu.Unlock()
		if state != agentv1.InputState_INPUT_STATE_WAITING || code != "" {
			t.Fatalf("at start %v: state %s, code %q", atStart, state, code)
		}
		if m.Accept(refOf(m, "1-2")) == nil || m.Refuse(refOf(m, "1-2")) == nil {
			t.Fatalf("at start %v: answered", atStart)
		}
		press(m, 5, "123456")
		_ = m.input(keys(5))
		if replayed != 0 {
			t.Fatalf("at start %v: %d replayed", atStart, replayed)
		}
	}
}

// A security key without a smartcard reader must not take the only
// keyboard slot, even if its keyboard identity was previously retained.
func TestSecurityKeyWithoutReaderCannotType(t *testing.T) {
	key := usbKeyboard("1-1", "key")
	key.Interfaces = []*usbvmv1.Interface{{Class: 3, Subclass: 1, Protocol: 1}, {Class: 3}}
	key.SecurityKey = true
	kbd := usbKeyboard("1-2", "keyboard")
	replayed := 0
	m := &Manager{
		Passes:        allPass,
		BootAdmits:    func(id string) bool { return id == identity(key) },
		FirstKeyboard: func() bool { return true },
		newInput: func(usbvmv1.InputKind, []*usbvmv1.AbsAxis, func(uint32)) (replayer, error) {
			return fakeReplay{&replayed}, nil
		},
	}
	send := func(msg *usbvmv1.InputMessage) {
		t.Helper()
		if err := m.input(msg); err != nil {
			t.Fatal(err)
		}
	}
	send(announce(1, key.BusId, usbvmv1.InputKind_INPUT_KIND_KEYBOARD))
	m.set(true, []*usbvmv1.Device{key, kbd})
	if ids, _ := m.SecurityKeys(); len(ids) != 1 {
		t.Fatal("FIDO function unavailable to the vault")
	}
	if m.inputState(key.BusId) != agentv1.InputState_INPUT_STATE_UNSPECIFIED || m.codeOf(key.BusId) != "" || m.Accept(refOf(m, key.BusId)) == nil {
		t.Fatal("security key offered keyboard admission")
	}
	send(keys(1))
	send(announce(2, kbd.BusId, usbvmv1.InputKind_INPUT_KIND_KEYBOARD))
	// The driver may stop reporting FIDO while the key remains plugged in.
	m.set(true, []*usbvmv1.Device{usbKeyboard(key.BusId, key.Serial), kbd})
	if d := m.Agent().Devices; !d[0].SecurityKey || d[1].SecurityKey {
		t.Fatal("security key not told to the interface")
	}
	send(keys(1))
	if replayed != 0 {
		t.Fatal("security key typed on the host")
	}
	send(keys(2))
	if replayed == 0 {
		t.Fatal("security key prevented admission of the first keyboard")
	}
}
