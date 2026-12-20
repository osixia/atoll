package usbvm

import (
	"os"

	"github.com/osixia/atoll/contracts/frame"
	"testing"
	"time"

	usbvmv1 "github.com/osixia/atoll/agent/internal/usbvmproto/v1"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
)

// fakeReplay counts the events replayed on the host.
type fakeReplay struct{ events *int }

func (f fakeReplay) replay(e []*usbvmv1.InputEvent) error { *f.events += len(e); return nil }
func (f fakeReplay) close()                               {}

func usbKeyboard(busID, serial string) *usbvmv1.Device {
	return &usbvmv1.Device{BusId: busID, VendorId: 0x046d, ProductId: 0xc31c, Serial: serial}
}

func announce(id uint32, busID string, kind usbvmv1.InputKind) *usbvmv1.InputMessage {
	return &usbvmv1.InputMessage{Body: &usbvmv1.InputMessage_Device{Device: &usbvmv1.InputDevice{Id: id, BusId: busID, Kind: kind}}}
}

func keys(id uint32) *usbvmv1.InputMessage {
	return &usbvmv1.InputMessage{Body: &usbvmv1.InputMessage_Events{Events: &usbvmv1.InputEvents{Id: id,
		Events: []*usbvmv1.InputEvent{{Type: evKey, Code: 30, Value: 1}, {Type: evSyn}}}}}
}

func TestInputAdmission(t *testing.T) {
	replayed := 0
	m := &Manager{newInput: func(usbvmv1.InputKind, []*usbvmv1.AbsAxis, func(uint32)) (replayer, error) {
		return fakeReplay{&replayed}, nil
	}}
	keyboard, mouse := usbvmv1.InputKind_INPUT_KIND_KEYBOARD, usbvmv1.InputKind_INPUT_KIND_MOUSE
	must := func(msg *usbvmv1.InputMessage) {
		t.Helper()
		if err := m.input(msg); err != nil {
			t.Fatal(err)
		}
	}
	state := func(busID string) agentv1.InputState {
		m.mu.Lock()
		defer m.mu.Unlock()
		return m.inputState(busID)
	}
	expect := func(what string, want int) {
		t.Helper()
		if replayed != want {
			t.Fatalf("%s: %d events replayed, want %d", what, replayed, want)
		}
	}

	// Present at the start: accepted.
	wait := fakeClock(m)
	m.set(true, []*usbvmv1.Device{usbKeyboard("1-1", "A")})
	must(announce(3, "1-1", keyboard))
	must(keys(3))
	expect("keyboard present at the start", 2)

	// Plugged in later, once the start settled: it waits, and so does its mouse.
	wait(bootCalm)
	m.set(true, []*usbvmv1.Device{usbKeyboard("1-1", "A"), usbKeyboard("1-2", "B")})
	must(announce(4, "1-2", mouse))
	if state("1-2") != agentv1.InputState_INPUT_STATE_ACCEPTED {
		t.Fatalf("mouse alone: %s", state("1-2"))
	}
	must(announce(5, "1-2", keyboard))
	must(keys(5))
	must(keys(4))
	expect("keyboard plugged in later", 2)
	if state("1-2") != agentv1.InputState_INPUT_STATE_WAITING {
		t.Fatalf("new keyboard: %s", state("1-2"))
	}
	if err := m.Accept("1-1"); err == nil {
		t.Error("a keyboard already accepted is accepted again")
	}
	if err := m.Accept("1-2"); err != nil {
		t.Fatal(err)
	}
	must(keys(5))
	expect("keyboard accepted", 4)

	// The keyboard of the start unplugged then plugged in again: it waits.
	m.set(true, []*usbvmv1.Device{usbKeyboard("1-2", "B")})
	m.set(true, []*usbvmv1.Device{usbKeyboard("1-1", "A"), usbKeyboard("1-2", "B")})
	must(announce(3, "1-1", keyboard))
	if state("1-1") != agentv1.InputState_INPUT_STATE_WAITING {
		t.Fatalf("keyboard of the start plugged in again: %s", state("1-1"))
	}
	if err := m.Accept("1-1"); err != nil {
		t.Fatal(err)
	}

	// Unplugged then plugged in again: it waits again.
	m.set(true, []*usbvmv1.Device{usbKeyboard("1-1", "A")})
	m.set(true, []*usbvmv1.Device{usbKeyboard("1-1", "A"), usbKeyboard("1-2", "B")})
	must(announce(5, "1-2", keyboard))
	if state("1-2") != agentv1.InputState_INPUT_STATE_WAITING {
		t.Fatalf("keyboard plugged in again: %s", state("1-2"))
	}
	if err := m.Refuse("1-2"); err != nil {
		t.Fatal(err)
	}
	must(keys(5))
	expect("keyboard refused", 4)
	if err := m.Accept("1-2"); err != nil {
		t.Fatalf("a refused keyboard accepted after all: %v", err)
	}
	must(keys(5))
	expect("keyboard accepted after a refusal", 6)

	// Another device in the same port is not the one accepted at the start.
	m.set(true, []*usbvmv1.Device{usbKeyboard("1-1", "C")})
	must(announce(3, "1-1", keyboard))
	if state("1-1") != agentv1.InputState_INPUT_STATE_WAITING {
		t.Fatalf("another keyboard in the port of the first: %s", state("1-1"))
	}

	// Announced before the inventory lists it: nothing passes, then it waits.
	m.set(true, []*usbvmv1.Device{usbKeyboard("1-1", "C")})
	must(announce(7, "1-4", keyboard))
	must(keys(7))
	expect("keyboard not yet in the inventory", 6)
	if state("1-4") != agentv1.InputState_INPUT_STATE_UNSPECIFIED {
		t.Fatalf("keyboard not yet in the inventory: %s", state("1-4"))
	}
	m.set(true, []*usbvmv1.Device{usbKeyboard("1-1", "C"), usbKeyboard("1-4", "D")})
	if state("1-4") != agentv1.InputState_INPUT_STATE_WAITING {
		t.Fatalf("keyboard then listed: %s", state("1-4"))
	}
	must(keys(7))
	expect("keyboard listed, waiting", 6)

	for _, bad := range []*usbvmv1.InputMessage{
		announce(9, "1-1", usbvmv1.InputKind_INPUT_KIND_UNSPECIFIED),
		announce(maxInputID, "1-1", keyboard),
		announce(9, "x", keyboard),
		{Body: &usbvmv1.InputMessage_Events{Events: &usbvmv1.InputEvents{Id: 3, Events: make([]*usbvmv1.InputEvent, maxInputBatch+1)}}},
		{},
	} {
		if err := m.input(bad); err == nil {
			t.Errorf("%v accepted", bad)
		}
	}
}

func TestInputAllowed(t *testing.T) {
	keyboard := &virtualInput{kind: usbvmv1.InputKind_INPUT_KIND_KEYBOARD}
	mouse := &virtualInput{kind: usbvmv1.InputKind_INPUT_KIND_MOUSE}
	for _, c := range []struct {
		device *virtualInput
		event  *usbvmv1.InputEvent
		want   bool
	}{
		{keyboard, &usbvmv1.InputEvent{Type: evKey, Code: 30, Value: 1}, true},
		{keyboard, &usbvmv1.InputEvent{Type: evKey, Code: btnLeft, Value: 1}, false},
		{keyboard, &usbvmv1.InputEvent{Type: evKey, Code: 30, Value: 7}, false},
		{keyboard, &usbvmv1.InputEvent{Type: evRel, Code: 0, Value: 1}, false},
		{keyboard, &usbvmv1.InputEvent{Type: 0x11, Code: 0, Value: 1}, false},
		{mouse, &usbvmv1.InputEvent{Type: evKey, Code: btnLeft, Value: 1}, true},
		{mouse, &usbvmv1.InputEvent{Type: evKey, Code: 30, Value: 1}, false},
		{mouse, &usbvmv1.InputEvent{Type: evRel, Code: 8, Value: -1}, true},
		{mouse, &usbvmv1.InputEvent{Type: evRel, Code: 0, Value: maxRelative + 1}, false},
		{mouse, &usbvmv1.InputEvent{Type: evRel, Code: 9, Value: 1}, false},
		{mouse, &usbvmv1.InputEvent{Type: evSyn, Code: synReport}, true},
		{mouse, &usbvmv1.InputEvent{Type: evSyn, Code: 3}, false},
	} {
		if got := c.device.allowed(c.event); got != c.want {
			t.Errorf("%s %v: got %v", c.device.kind, c.event, got)
		}
	}
}

// A device is replayed on the host once accepted only, and the lights of the
// session reach an accepted keyboard only.
func TestInputReplayOnceAccepted(t *testing.T) {
	replayed, created := 0, 0
	var leds func(uint32)
	m := &Manager{newInput: func(_ usbvmv1.InputKind, _ []*usbvmv1.AbsAxis, l func(uint32)) (replayer, error) {
		created++
		leds = l
		return fakeReplay{&replayed}, nil
	}}
	wait := fakeClock(m)
	m.set(true, nil)
	wait(bootCalm)
	m.set(true, []*usbvmv1.Device{usbKeyboard("1-2", "B")})
	if err := m.input(announce(5, "1-2", usbvmv1.InputKind_INPUT_KIND_KEYBOARD)); err != nil {
		t.Fatal(err)
	}
	_ = m.input(keys(5))
	if created != 0 {
		t.Fatal("a keyboard that waits is replayed on the host")
	}
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	m.inputStream = w
	if err := m.Accept("1-2"); err != nil {
		t.Fatal(err)
	}
	_ = m.input(keys(5))
	if created != 1 || replayed != 2 {
		t.Fatalf("accepted: %d created, %d replayed", created, replayed)
	}
	leds(0b010)
	var got usbvmv1.InputLeds
	if err := frame.Read(r, &got, MaxFrame, nil); err != nil || got.Id != 5 || got.Leds != 0b010 {
		t.Fatalf("lights %v: %v", &got, err)
	}
	if err := m.Refuse("1-2"); err != nil {
		t.Fatal(err)
	}
	w.Close()
	leds(0b001) // the stream is closed: a write would fail and be logged
	if m.inputs[5].replay != nil {
		t.Fatal("a stopped keyboard is still replayed")
	}
}

func TestTouchAxes(t *testing.T) {
	good := []*usbvmv1.AbsAxis{{Code: 0x35, Min: 0, Max: 4095}, {Code: 0x36, Min: 0, Max: 4095}, {Code: absMTTracker, Min: 0, Max: 65535}, {Code: 0x2f, Min: 0, Max: 9}}
	if !ValidAxes(good) {
		t.Fatal("a touch screen refused")
	}
	for _, bad := range [][]*usbvmv1.AbsAxis{
		nil,
		{{Code: 0x35, Min: 10, Max: 10}},
		{{Code: 0x35, Min: 0, Max: 1 << 25}},
		{{Code: 0x35, Min: 0, Max: 10}, {Code: 0x35, Min: 0, Max: 10}},
		{{Code: 0x08, Min: 0, Max: 10}},
		{{Code: absMTTracker, Min: 0, Max: 10}},
	} {
		if ValidAxes(bad) {
			t.Errorf("%v accepted", bad)
		}
	}
	touch := &virtualInput{kind: usbvmv1.InputKind_INPUT_KIND_TOUCH, axes: good}
	for _, c := range []struct {
		e    *usbvmv1.InputEvent
		want bool
	}{
		{&usbvmv1.InputEvent{Type: evAbs, Code: 0x35, Value: 100}, true},
		{&usbvmv1.InputEvent{Type: evAbs, Code: 0x35, Value: 5000}, false},
		{&usbvmv1.InputEvent{Type: evAbs, Code: absMTTracker, Value: -1}, true},
		{&usbvmv1.InputEvent{Type: evAbs, Code: 0x00, Value: 1}, false},
		{&usbvmv1.InputEvent{Type: evKey, Code: btnTouch, Value: 1}, true},
		{&usbvmv1.InputEvent{Type: evKey, Code: 30, Value: 1}, false},
		{&usbvmv1.InputEvent{Type: evRel, Code: 0, Value: 1}, false},
	} {
		if got := touch.allowed(c.e); got != c.want {
			t.Errorf("%v: got %v", c.e, got)
		}
	}
}

// Plugged in later, a keyboard LockAdmits lets in passes at once and stays
// accepted, unplugged then plugged in again it asks again; any other waits.
// The start passes as before.
func TestInputAdmissionWhileLocked(t *testing.T) {
	replayed := 0
	letIn := map[string]bool{}
	m := &Manager{newInput: func(usbvmv1.InputKind, []*usbvmv1.AbsAxis, func(uint32)) (replayer, error) {
		return fakeReplay{&replayed}, nil
	}, LockAdmits: func(identity string) bool { return letIn[identity] }}
	keyboard := usbvmv1.InputKind_INPUT_KIND_KEYBOARD
	state := func(busID string) agentv1.InputState {
		m.mu.Lock()
		defer m.mu.Unlock()
		return m.inputState(busID)
	}
	wait := fakeClock(m)
	m.set(true, nil)
	wait(bootCalm)
	m.set(true, nil)
	letIn[identity(usbKeyboard("1-1", "A"))] = true
	m.set(true, []*usbvmv1.Device{usbKeyboard("1-1", "A"), usbKeyboard("1-2", "B")})
	for _, msg := range []*usbvmv1.InputMessage{announce(3, "1-1", keyboard), announce(4, "1-2", keyboard), keys(3), keys(4)} {
		if err := m.input(msg); err != nil {
			t.Fatal(err)
		}
	}
	if state("1-1") != agentv1.InputState_INPUT_STATE_ACCEPTED || replayed != 2 {
		t.Fatalf("retained keyboard while locked: %s, %d events", state("1-1"), replayed)
	}
	if state("1-2") != agentv1.InputState_INPUT_STATE_WAITING {
		t.Fatalf("other keyboard while locked: %s", state("1-2"))
	}
	// Unlocked, it stays accepted; plugged in again, it waits.
	letIn = map[string]bool{}
	if state("1-1") != agentv1.InputState_INPUT_STATE_ACCEPTED {
		t.Fatalf("retained keyboard once unlocked: %s", state("1-1"))
	}
	m.set(true, []*usbvmv1.Device{usbKeyboard("1-2", "B")})
	m.set(true, []*usbvmv1.Device{usbKeyboard("1-1", "A"), usbKeyboard("1-2", "B")})
	if err := m.input(announce(3, "1-1", keyboard)); err != nil {
		t.Fatal(err)
	}
	if state("1-1") != agentv1.InputState_INPUT_STATE_WAITING {
		t.Fatalf("plugged in again once unlocked: %s", state("1-1"))
	}
}

// A keyboard accepted, by a click or its code, before the opening or while
// locked serves only to open or unlock: once both are done, it waits again
// with a new code, and its keys no longer pass; accepted then, it stays.
func TestInputAcceptedToUnlockOnly(t *testing.T) {
	replayed := 0
	locked := true
	m := &Manager{newInput: func(usbvmv1.InputKind, []*usbvmv1.AbsAxis, func(uint32)) (replayer, error) {
		return fakeReplay{&replayed}, nil
	}, IsletsLocked: func() bool { return locked }}
	keyboard := usbvmv1.InputKind_INPUT_KIND_KEYBOARD
	state := func(busID string) agentv1.InputState {
		m.mu.Lock()
		defer m.mu.Unlock()
		return m.inputState(busID)
	}
	must := func(msg *usbvmv1.InputMessage) {
		t.Helper()
		if err := m.input(msg); err != nil {
			t.Fatal(err)
		}
	}
	wait := fakeClock(m)
	m.set(true, nil)
	wait(bootCalm)
	m.set(true, nil)
	m.set(true, []*usbvmv1.Device{usbKeyboard("1-1", "A")})
	must(announce(3, "1-1", keyboard))
	m.mu.Lock()
	first := m.codeOf("1-1")
	m.mu.Unlock()
	if err := m.Accept("1-1"); err != nil {
		t.Fatal(err)
	}
	must(keys(3))
	if state("1-1") != agentv1.InputState_INPUT_STATE_ACCEPTED || replayed != 2 {
		t.Fatalf("accepted while locked: %s, %d events", state("1-1"), replayed)
	}
	locked = false
	must(keys(3))
	if state("1-1") != agentv1.InputState_INPUT_STATE_WAITING || replayed != 2 {
		t.Fatalf("once unlocked: %s, %d events", state("1-1"), replayed)
	}
	m.mu.Lock()
	again := m.codeOf("1-1")
	m.mu.Unlock()
	if again == "" || again == first {
		t.Fatalf("once unlocked, a new code: %q after %q", again, first)
	}
	if err := m.Accept("1-1"); err != nil {
		t.Fatal(err)
	}
	must(keys(3))
	if state("1-1") != agentv1.InputState_INPUT_STATE_ACCEPTED || replayed != 4 {
		t.Fatalf("accepted once open: %s, %d events", state("1-1"), replayed)
	}
}

func TestFirstKeyboard(t *testing.T) {
	const keyboard = usbvmv1.InputKind_INPUT_KIND_KEYBOARD
	const accepted, waiting = agentv1.InputState_INPUT_STATE_ACCEPTED, agentv1.InputState_INPUT_STATE_WAITING
	old := usbKeyboard("1-4", "old")
	first, second := usbKeyboard("1-1", ""), usbKeyboard("1-2", "")
	stick := usbKeyboard("1-3", "stick")
	stick.DeviceClass = 8
	for _, tc := range []struct {
		name                                         string
		inputsFirst, late, known, bluetooth, blocked bool
		want                                         agentv1.InputState
	}{
		{name: "remembered keyboard absent", want: accepted},
		{name: "both inputs before inventory", inputsFirst: true, want: accepted},
		{name: "plugged at opening screen", late: true, want: accepted},
		{name: "retained keyboard present", known: true, want: waiting},
		{name: "Bluetooth in use", bluetooth: true, want: waiting},
		{name: "exception disabled", blocked: true, want: waiting},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := &Manager{FirstKeyboard: func() bool { return !tc.blocked }, BootAdmits: func(id string) bool { return id == identity(old) }, BluetoothVM: &waitingBluetooth{keyboard: tc.bluetooth}}
			send := func(msg *usbvmv1.InputMessage) {
				t.Helper()
				if err := m.input(msg); err != nil {
					t.Fatal(err)
				}
			}
			wait := fakeClock(m)
			devices := []*usbvmv1.Device{stick, first, second}
			if tc.known {
				devices = append(devices, old)
			}
			if tc.late {
				m.set(true, []*usbvmv1.Device{stick})
				wait(bootCalm)
			}
			if !tc.inputsFirst {
				m.set(true, devices)
			}
			send(announce(3, stick.BusId, keyboard))
			send(announce(4, second.BusId, usbvmv1.InputKind_INPUT_KIND_MOUSE))
			send(announce(1, first.BusId, keyboard))
			send(announce(2, second.BusId, keyboard))
			if tc.inputsFirst {
				m.set(true, devices)
			}
			if tc.known {
				send(announce(5, old.BusId, keyboard))
				if m.inputState(old.BusId) != accepted {
					t.Fatal("retained keyboard blocked")
				}
			}
			if m.inputState(first.BusId) != tc.want || m.inputState(second.BusId) != waiting || m.inputState(stick.BusId) != waiting {
				t.Fatalf("first %v, second %v, stick %v", m.inputState(first.BusId), m.inputState(second.BusId), m.inputState(stick.BusId))
			}
			if err := m.Refuse(first.BusId); err != nil {
				t.Fatal(err)
			}
			m.set(true, nil)
			m.set(false, nil)
			m.set(true, []*usbvmv1.Device{second})
			send(announce(2, second.BusId, keyboard))
			if m.inputState(second.BusId) != waiting {
				t.Fatal("exception reused after removal and restart")
			}
		})
	}
}

func TestFirstKeyboardRetainedOnUseAfterOpening(t *testing.T) {
	locked := true
	replayed := 0
	used := make(chan bool, 2)
	m := &Manager{FirstKeyboard: func() bool { return true }, BootAdmits: func(string) bool { return false },
		IsletsLocked: func() bool { return locked },
		Used:         func(_, _ string, keyboard bool) { used <- keyboard },
		newInput: func(usbvmv1.InputKind, []*usbvmv1.AbsAxis, func(uint32)) (replayer, error) {
			return fakeReplay{&replayed}, nil
		}}
	m.set(true, []*usbvmv1.Device{usbKeyboard("1-1", "new")})
	if err := m.input(announce(1, "1-1", usbvmv1.InputKind_INPUT_KIND_KEYBOARD)); err != nil {
		t.Fatal(err)
	}
	if err := m.input(keys(1)); err != nil || replayed != 2 || m.inputs[1].used {
		t.Fatalf("before opening: %v, replayed %d", err, replayed)
	}
	locked = false
	if err := m.input(keys(1)); err != nil || replayed != 4 {
		t.Fatalf("after opening: %v, replayed %d", err, replayed)
	}
	select {
	case keyboard := <-used:
		if !keyboard {
			t.Fatal("retained as mouse")
		}
	case <-time.After(time.Second):
		t.Fatal("not retained after opening")
	}
}

// A new computer runs the VM for the organization file even when USB
// input is disabled. Neither the inventory nor a click grants permission.
func TestInputDisabledBeforeOpening(t *testing.T) {
	const keyboard = usbvmv1.InputKind_INPUT_KIND_KEYBOARD
	const mouse = usbvmv1.InputKind_INPUT_KIND_MOUSE
	for _, tc := range []struct {
		name                  string
		rescue, retainedFirst bool
	}{
		{"built-in keyboard", false, false},
		{"first keyboard unknown", true, false},
		{"first keyboard retained", true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			first, old := usbKeyboard("1-1", "first"), usbKeyboard("1-2", "old")
			open, locked := false, false
			events := 0
			m := &Manager{
				FirstKeyboard: func() bool { return tc.rescue },
				BootAdmits:    func(id string) bool { return id == identity(old) || tc.retainedFirst && id == identity(first) },
				InputAllowed:  func(first bool) bool { return open || first },
				IsletsLocked:  func() bool { return !open || locked },
				newInput: func(usbvmv1.InputKind, []*usbvmv1.AbsAxis, func(uint32)) (replayer, error) {
					return fakeReplay{&events}, nil
				},
			}
			send := func(msg *usbvmv1.InputMessage) {
				t.Helper()
				if err := m.input(msg); err != nil {
					t.Fatal(err)
				}
			}
			m.set(true, []*usbvmv1.Device{first, old, usbKeyboard("1-3", "mouse"), usbKeyboard("1-4", "touch")})
			send(announce(1, first.BusId, keyboard))
			send(announce(2, old.BusId, keyboard))
			send(announce(3, "1-3", mouse))
			send(announce(4, first.BusId, mouse))
			touch := announce(5, "1-4", usbvmv1.InputKind_INPUT_KIND_TOUCH)
			touch.GetDevice().Axes = []*usbvmv1.AbsAxis{{Code: 0, Max: 100}}
			send(touch)
			for _, bus := range []string{first.BusId, old.BusId} {
				if m.codeOf(bus) != "" || m.Accept(bus) == nil {
					t.Fatalf("offered or accepted %s before opening", bus)
				}
			}
			check := func(id uint32, want bool) {
				t.Helper()
				before := events
				send(keys(id))
				if (events > before) != want {
					t.Fatalf("input %d forwarded, want %v (before %d, after %d)", id, want, before, events)
				}
			}
			for id := uint32(1); id <= 5; id++ {
				check(id, id == 1 && tc.rescue)
			}
			open = true
			if !tc.rescue {
				if err := m.Accept(first.BusId); err != nil {
					t.Fatal(err)
				}
			}
			for id := uint32(1); id <= 5; id++ {
				check(id, true)
			}
			locked = true
			check(2, true)
			check(3, true)
			locked, open = false, false
			check(2, false)
			check(3, false)
		})
	}
}
