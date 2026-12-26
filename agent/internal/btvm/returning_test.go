package btvm

import (
	"net"
	"path/filepath"
	"testing"
	"testing/synctest"
	"time"

	btvmv1 "github.com/osixia/atoll/agent/internal/btvmproto/v1"
	"github.com/osixia/atoll/agent/internal/personaldir"
	usbvmv1 "github.com/osixia/atoll/agent/internal/usbvmproto/v1"
)

// The keyboard and the mouse in use when the VM starts again for the person
// are told until they come back, then as long, then no more.
func TestInputsReturning(t *testing.T) {
	const mouse = "AA:BB:CC:DD:EE:04"
	devices := []*btvmv1.Device{
		{Address: testKeyboard, Icon: "input-keyboard", Paired: true, Connected: true},
		{Address: mouse, Icon: "input-mouse", Paired: true, Connected: true},
	}
	// The input id of the device address arrives.
	arrives := func(t *testing.T, m *Manager, id uint32, address string, kind usbvmv1.InputKind) {
		t.Helper()
		if err := m.input(&usbvmv1.InputMessage{Body: &usbvmv1.InputMessage_Device{Device: &usbvmv1.InputDevice{Id: id, BusId: address, Kind: kind}}}); err != nil {
			t.Fatal(err)
		}
	}
	const keyboard, pointer = usbvmv1.InputKind_INPUT_KIND_KEYBOARD, usbvmv1.InputKind_INPUT_KIND_MOUSE
	run := func(name string, accepted bool, check func(t *testing.T, m *Manager, told *int)) {
		t.Run(name, func(t *testing.T) {
			space := spaceWith(t, stored(headsetA, headsetInfo))
			path := filepath.Join(t.TempDir(), "bluetooth.pb")
			synctest.Test(t, func(t *testing.T) {
				host, vm := net.Pipe()
				defer host.Close()
				defer vm.Close()
				told := 0
				m := &Manager{Store: Store{Path: path}}
				m.SetAdapter(true)
				m.conn, m.status = host, &btvmv1.Status{Ready: true, Adapter: true, Devices: devices}
				if accepted {
					m.acceptedKeyboards = []string{testKeyboard}
				}
				// The keyboard with its touchpad, the mouse with keys.
				arrives(t, m, 1, testKeyboard, pointer)
				arrives(t, m, 2, testKeyboard, keyboard)
				arrives(t, m, 3, mouse, pointer)
				if m.State().Returning != (Returning{}) {
					t.Fatal("told before any cut")
				}
				m.Changed = func() { told++ }
				m.Reload(space)
				told = 0
				check(t, m, &told)
				m.mu.Lock()
				m.stopReturningLocked()
				m.mu.Unlock()
			})
		})
	}
	want := func(t *testing.T, step string, m *Manager, r Returning) {
		t.Helper()
		if got := m.State().Returning; got != r {
			t.Fatalf("%s: %+v, want %+v", step, got, r)
		}
	}
	restarted := func(m *Manager) {
		m.disconnected()
		m.mu.Lock()
		m.inputs = nil
		m.mu.Unlock()
	}
	run("back one after the other", true, func(t *testing.T, m *Manager, told *int) {
		want(t, "cut", m, Returning{Keyboard: true, Mouse: true})
		// The VM about to stop is no longer believed.
		arrives(t, m, 2, testKeyboard, keyboard)
		want(t, "old VM", m, Returning{Keyboard: true, Mouse: true})
		restarted(m)
		*told = 0
		arrives(t, m, 1, testKeyboard, pointer)
		want(t, "touchpad alone", m, Returning{Keyboard: true, Mouse: true})
		arrives(t, m, 2, testKeyboard, keyboard)
		want(t, "keyboard back", m, Returning{Mouse: true})
		arrives(t, m, 3, mouse, pointer)
		want(t, "both back", m, Returning{})
		if *told != 2 {
			t.Fatalf("told %d times", *told)
		}
		time.Sleep(ReturningEnd)
		synctest.Wait()
		if *told != 2 {
			t.Fatal("told after their return")
		}
	})
	run("never back", true, func(t *testing.T, m *Manager, told *int) {
		restarted(m)
		time.Sleep(ReturningLate)
		synctest.Wait()
		want(t, "late", m, Returning{Keyboard: true, Mouse: true, Late: true})
		time.Sleep(ReturningEnd - ReturningLate)
		synctest.Wait()
		want(t, "end", m, Returning{})
	})
	run("cut again", true, func(t *testing.T, m *Manager, told *int) {
		restarted(m)
		time.Sleep(ReturningLate - time.Second)
		host, vm := net.Pipe()
		defer host.Close()
		defer vm.Close()
		m.mu.Lock()
		m.conn, m.personal = host, true
		m.mu.Unlock()
		m.Reload(personaldir.Closed{})
		time.Sleep(2 * time.Second)
		synctest.Wait()
		want(t, "counted again", m, Returning{Keyboard: true, Mouse: true})
	})
	run("keyboard never accepted", false, func(t *testing.T, m *Manager, _ *int) {
		want(t, "cut", m, Returning{Mouse: true})
	})
	run("refused by the rules", true, func(t *testing.T, m *Manager, _ *int) {
		m.Refuse = func(address, _ string) bool { return address == testKeyboard }
		want(t, "refused", m, Returning{Mouse: true})
	})
	run("forgotten", true, func(t *testing.T, m *Manager, _ *int) {
		m.mu.Lock()
		m.notReturningLocked(mouse)
		m.mu.Unlock()
		want(t, "forgotten", m, Returning{Keyboard: true})
	})
	run("failing", true, func(t *testing.T, m *Manager, _ *int) {
		m.mu.Lock()
		m.failed = true
		m.mu.Unlock()
		want(t, "failing", m, Returning{})
	})
	run("turned off", true, func(t *testing.T, m *Manager, _ *int) {
		if err := m.SetEnabled(false); err != nil {
			t.Fatal(err)
		}
		if err := m.SetEnabled(true); err != nil {
			t.Fatal(err)
		}
		want(t, "on again", m, Returning{})
	})
}
