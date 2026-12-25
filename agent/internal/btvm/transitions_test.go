package btvm

import (
	btvmv1 "github.com/osixia/atoll/agent/internal/btvmproto/v1"
	"github.com/osixia/atoll/agent/internal/usbvm"
	usbvmv1 "github.com/osixia/atoll/agent/internal/usbvmproto/v1"
	"testing"
)

type revocationReplay struct{ events, closed *int }

func (r revocationReplay) Replay(e []*usbvmv1.InputEvent) error { *r.events += len(e); return nil }
func (r revocationReplay) Close()                               { *r.closed++ }
func TestBluetoothRevocationIsLocal(t *testing.T) {
	const address = "AA:BB:CC:DD:EE:01"
	events, closed := 0, 0
	denied := false
	m := &Manager{}
	m.load()
	m.acceptedKeyboards = []string{address}
	m.Refuse = func(string, string) bool { return denied }
	m.status = &btvmv1.Status{Ready: true, Adapter: true, Devices: []*btvmv1.Device{{Address: address, Paired: true, Connected: true, Icon: "input-keyboard"}}}
	m.newInput = func(usbvmv1.InputKind, []*usbvmv1.AbsAxis, func(uint32)) (usbvm.Replayer, error) {
		return revocationReplay{&events, &closed}, nil
	}
	if err := m.input(inputDevice(1, address, usbvmv1.InputKind_INPUT_KIND_KEYBOARD)); err != nil {
		t.Fatal(err)
	}
	key := inputEvents(1, &usbvmv1.InputEvent{Type: 1, Code: 30, Value: 1})
	_ = m.input(key)
	if events != 1 {
		t.Fatal("positive control")
	}
	denied = true
	m.Recheck()
	_ = m.input(key)
	if events != 1 || closed != 1 {
		t.Fatal("denied keyboard still active", events, closed)
	}
	denied = false
	_ = m.input(key)
	if events != 2 {
		t.Fatal("keyboard did not resume")
	}
	m.SetForbidden(true)
	_ = m.input(key)
	if events != 2 || closed != 2 {
		t.Fatal("forbidden Bluetooth still active", events, closed)
	}
	m.SetForbidden(false)
	_ = m.input(key)
	m.SetEnabled(false)
	_ = m.input(key)
	if events != 3 || closed != 3 {
		t.Fatal("disabled Bluetooth still active", events, closed)
	}
}

// A keyboard no longer paired leaves no key pressed in the session, whether
// the VM says so by its keys or by its state.
func TestUnpairedKeyboardLeavesNothingPressed(t *testing.T) {
	const address = "AA:BB:CC:DD:EE:01"
	for name, unpair := range map[string]func(*Manager){
		"keys": func(m *Manager) { m.keep(testKeys()) },
		"state": func(m *Manager) {
			m.status.Devices[0].Paired = false
			_ = m.input(inputEvents(1, &usbvmv1.InputEvent{Type: 1, Code: 31, Value: 1}))
		},
	} {
		t.Run(name, func(t *testing.T) {
			events, closed := 0, 0
			m := &Manager{}
			m.load()
			m.acceptedKeyboards = []string{address}
			m.status = &btvmv1.Status{Ready: true, Adapter: true, Devices: []*btvmv1.Device{{Address: address, Paired: true, Connected: true, Icon: "input-keyboard"}}}
			m.newInput = func(usbvmv1.InputKind, []*usbvmv1.AbsAxis, func(uint32)) (usbvm.Replayer, error) {
				return revocationReplay{&events, &closed}, nil
			}
			if err := m.input(inputDevice(1, address, usbvmv1.InputKind_INPUT_KIND_KEYBOARD)); err != nil {
				t.Fatal(err)
			}
			if err := m.input(inputEvents(1, &usbvmv1.InputEvent{Type: 1, Code: 30, Value: 1})); err != nil {
				t.Fatal(err)
			}
			if unpair(m); events != 1 || closed != 1 {
				t.Fatalf("%d events, closed %d times", events, closed)
			}
		})
	}
}
