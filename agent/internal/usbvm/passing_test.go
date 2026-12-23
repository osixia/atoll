package usbvm

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	usbvmv1 "github.com/osixia/atoll/agent/internal/usbvmproto/v1"
	"github.com/osixia/atoll/contracts/policy"
)

func allPass() Passing { return Passing{Open: true} }

// passingDevices are one device of each function, all present at the start.
func passingDevices() []*usbvmv1.Device {
	return []*usbvmv1.Device{
		dock(),
		usbKeyboard("1-1", "keyboard"),
		usbKeyboard("1-2", "mouse"),
		{BusId: "1-3", SecurityKey: true, Interfaces: []*usbvmv1.Interface{{Class: 3}}},
		{BusId: "1-4", Interfaces: []*usbvmv1.Interface{{Class: 8}}},
		{BusId: "1-5", Playback: true, Capture: true},
		{BusId: "1-6", Interfaces: []*usbvmv1.Interface{{Class: 2, Subclass: 6}}},
		{BusId: "1-7", Interfaces: []*usbvmv1.Interface{{Class: 0xe0, Subclass: 1, Protocol: 1}}},
	}
}

// What passes follows what osixia-atoll-agent decides, at the inventory as
// at each change and once the VM starts again: unset, nothing does, not even a
// keyboard retained and present at the start; before the opening, the
// input and the FIDO function alone; a space closed takes the rest back.
func TestPassing(t *testing.T) {
	mode := policy.LendAlways
	m := lendManager(t, &mode)
	dir := t.TempDir()
	m.Passes = nil
	m.BootAdmits = func(string) bool { return true }
	m.Config = Config{UID: os.Getuid(), Sockets: filepath.Join(dir, "usb"), AudioSockets: filepath.Join(dir, "audio"), NetworkSockets: []string{filepath.Join(dir, "network.sock")}}
	events := 0
	m.newInput = func(usbvmv1.InputKind, []*usbvmv1.AbsAxis, func(uint32)) (replayer, error) {
		return fakeReplay{&events}, nil
	}
	defer m.detachAll()
	defer m.endLendings()
	announceAll := func() {
		m.mu.Lock()
		m.cid = 1 << 30 // no such VM
		m.mu.Unlock()
		m.set(true, passingDevices())
		_ = m.input(announce(1, "1-1", usbvmv1.InputKind_INPUT_KIND_KEYBOARD))
		_ = m.input(announce(2, "1-2", usbvmv1.InputKind_INPUT_KIND_MOUSE))
	}
	m.SetNetworkReady(true)
	check := func(name string, want Passing) {
		t.Helper()
		if want.Open {
			want = Passing{Open: true, Typing: true, Files: true, Adapter: true}
		}
		secKeys, _ := m.SecurityKeys()
		files, _ := m.StorageKeys()
		m.mu.Lock()
		got := Passing{Open: len(m.audio) == 2, Typing: len(secKeys) == 1, Files: len(files) == 1, Adapter: len(m.adapters) == 1}
		network, lent := len(m.networkLinks) == 1, len(m.lendings) == 1
		m.mu.Unlock()
		if got != want || network != want.Open || lent != want.Open {
			t.Errorf("%s: %+v, network %t, lent %t, want %+v", name, got, network, lent, want)
		}
		if !want.Files {
			if _, _, err := m.Files([]string{".conf"}, 10); !errors.Is(err, errClosed) {
				t.Errorf("%s: files: %v", name, err)
			}
			if _, err := m.ReadFile(refOf(m, "1-4"), "sda1/a.conf", 10); !errors.Is(err, errClosed) {
				t.Errorf("%s: read: %v", name, err)
			}
			if _, err := m.WriteFile(refOf(m, "1-4"), "", "a.conf", []byte("a")); !errors.Is(err, errClosed) {
				t.Errorf("%s: written: %v", name, err)
			}
			if m.CanWriteUpdate(refOf(m, "1-4")) {
				t.Errorf("%s: an update written", name)
			}
		}
		if !want.Typing {
			if _, err := m.OpenSecurityKey(); !errors.Is(err, ErrNoSecurityKey) {
				t.Errorf("%s: security key: %v", name, err)
			}
		}
		if !want.Open {
			if err := m.Attach("1-4", "debian"); !errors.Is(err, errClosed) {
				t.Errorf("%s: given to an islet: %v", name, err)
			}
		}
		for id := uint32(1); id <= 2; id++ {
			before := events
			_ = m.input(keys(id))
			if (events > before) != want.Typing {
				t.Errorf("%s: input %d passes: %t", name, id, events > before)
			}
		}
	}
	announceAll()
	check("nothing decided yet", Passing{})

	var now Passing
	m.Passes = func() Passing { return now }
	for _, c := range []struct {
		name string
		p    Passing
	}{
		{"before the opening", Passing{Typing: true}},
		{"with a Bluetooth keyboard retained", Passing{Typing: true, Adapter: true}},
		{"new computer", Passing{Typing: true, Files: true}},
		{"open", Passing{Open: true}},
		{"closed", Passing{Typing: true}},
	} {
		now = c.p
		m.Recheck()
		check(c.name, c.p)
		// The VM starts again: nothing more passes meanwhile nor after.
		m.set(false, nil)
		m.closeInputs()
		if ids, _ := m.SecurityKeys(); len(ids) != 0 || len(m.audio)+len(m.adapters)+len(m.networkLinks) != 0 {
			t.Errorf("%s: kept across a restart of the VM", c.name)
		}
		announceAll()
		check(c.name+", the VM started again", c.p)
	}
}

// Those who wait for the files of a key are told of a change.
func TestRecheckTells(t *testing.T) {
	m := &Manager{Passes: allPass}
	_, changed := m.StorageKeys()
	m.Recheck()
	select {
	case <-changed:
	default:
		t.Fatal("not told")
	}
}

// The exception of the first keyboard is left for when the lid closes, the
// keyboard plugged in before then; consumed then, once.
func TestFirstKeyboardOnceLidCloses(t *testing.T) {
	own, asked, events := true, 0, 0
	m := &Manager{Passes: func() Passing { return Passing{Typing: true} }, BootAdmits: func(string) bool { return false },
		OwnKeyboard:   func() bool { return own },
		FirstKeyboard: func() bool { asked++; return true },
		newInput: func(usbvmv1.InputKind, []*usbvmv1.AbsAxis, func(uint32)) (replayer, error) {
			return fakeReplay{&events}, nil
		}}
	m.set(true, []*usbvmv1.Device{usbKeyboard("1-1", "keyboard"), usbKeyboard("1-2", "other")})
	_ = m.input(announce(1, "1-1", usbvmv1.InputKind_INPUT_KIND_KEYBOARD))
	_ = m.input(announce(2, "1-2", usbvmv1.InputKind_INPUT_KIND_KEYBOARD))
	_ = m.input(keys(1))
	if asked != 0 || events != 0 {
		t.Fatal("considered with a keyboard of the computer")
	}
	own = false
	m.Recheck()
	_ = m.input(keys(1))
	first := events
	_ = m.input(keys(2))
	if asked != 1 || first == 0 || events != first {
		t.Fatalf("lid closed: asked %d, %d events, then %d", asked, first, events)
	}
}
