package usbvm

import (
	"os"
	"slices"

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
	m := &Manager{Passes: allPass, newInput: func(usbvmv1.InputKind, []*usbvmv1.AbsAxis, func(uint32)) (replayer, error) {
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
	if err := m.Accept(refOf(m, "1-1")); err == nil {
		t.Error("a keyboard already accepted is accepted again")
	}
	if err := m.Accept(refOf(m, "1-2")); err != nil {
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
	if err := m.Accept(refOf(m, "1-1")); err != nil {
		t.Fatal(err)
	}

	// Unplugged then plugged in again: it waits again.
	m.set(true, []*usbvmv1.Device{usbKeyboard("1-1", "A")})
	m.set(true, []*usbvmv1.Device{usbKeyboard("1-1", "A"), usbKeyboard("1-2", "B")})
	must(announce(5, "1-2", keyboard))
	if state("1-2") != agentv1.InputState_INPUT_STATE_WAITING {
		t.Fatalf("keyboard plugged in again: %s", state("1-2"))
	}
	if err := m.Refuse(refOf(m, "1-2")); err != nil {
		t.Fatal(err)
	}
	must(keys(5))
	expect("keyboard refused", 4)
	if err := m.Accept(refOf(m, "1-2")); err != nil {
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
	m := &Manager{Passes: allPass, newInput: func(_ usbvmv1.InputKind, _ []*usbvmv1.AbsAxis, l func(uint32)) (replayer, error) {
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
	if err := m.Accept(refOf(m, "1-2")); err != nil {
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
	if err := m.Refuse(refOf(m, "1-2")); err != nil {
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
	m := &Manager{Passes: allPass, newInput: func(usbvmv1.InputKind, []*usbvmv1.AbsAxis, func(uint32)) (replayer, error) {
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
	m := &Manager{Passes: allPass, newInput: func(usbvmv1.InputKind, []*usbvmv1.AbsAxis, func(uint32)) (replayer, error) {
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
	if err := m.Accept(refOf(m, "1-1")); err != nil {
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
	if err := m.Accept(refOf(m, "1-1")); err != nil {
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
			m := &Manager{Passes: allPass, FirstKeyboard: func() bool { return !tc.blocked }, BootAdmits: func(id string) bool { return id == identity(old) }, BluetoothVM: &waitingBluetooth{keyboard: tc.bluetooth}}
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
			if err := m.Refuse(refOf(m, first.BusId)); err != nil {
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
	m := &Manager{Passes: allPass, FirstKeyboard: func() bool { return true }, BootAdmits: func(string) bool { return false },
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

// A gadget that holds a hub presents its mouse and its keyboard under two
// bus identifiers: the mouse waits with the keyboard, so that it cannot
// click to accept it, as does one that comes together with a keyboard that
// waits elsewhere (ARCHITECTURE.md 11.6.1).
func TestPointerNearWaitingKeyboard(t *testing.T) {
	const keyboard, mouse = usbvmv1.InputKind_INPUT_KIND_KEYBOARD, usbvmv1.InputKind_INPUT_KIND_MOUSE
	events := 0
	m := &Manager{Passes: allPass, newInput: func(usbvmv1.InputKind, []*usbvmv1.AbsAxis, func(uint32)) (replayer, error) {
		return fakeReplay{&events}, nil
	}}
	send := func(msg *usbvmv1.InputMessage) {
		t.Helper()
		if err := m.input(msg); err != nil {
			t.Fatal(err)
		}
	}
	check := func(what string, id uint32, want bool) {
		t.Helper()
		before := events
		send(keys(id))
		if (events > before) != want {
			t.Fatalf("%s: input %d forwarded, want %v", what, id, want)
		}
	}
	removed := func(id uint32) *usbvmv1.InputMessage {
		return &usbvmv1.InputMessage{Body: &usbvmv1.InputMessage_Removed{Removed: &usbvmv1.InputRemoved{Id: id}}}
	}
	wait := fakeClock(m)
	start, touch := usbKeyboard("1-1", "start"), usbKeyboard("1-5", "touch")
	present := []*usbvmv1.Device{start, touch}
	plug := func(devices ...*usbvmv1.Device) {
		present = append(present, devices...)
		m.set(true, present)
	}
	unplug := func(busID string) {
		present = slices.DeleteFunc(present, func(d *usbvmv1.Device) bool { return d.BusId == busID })
		m.set(true, present)
	}

	// Present at the start: a keyboard, and a touch screen.
	m.set(true, present)
	send(announce(1, "1-1", keyboard))
	screen := announce(2, "1-5", usbvmv1.InputKind_INPUT_KIND_TOUCH)
	screen.GetDevice().Axes = []*usbvmv1.AbsAxis{{Code: 0, Max: 100}}
	send(screen)
	wait(bootCalm)

	// A hub with a mouse alone: accepted.
	plug(usbKeyboard("1-2", "hub"), usbKeyboard("1-2.1", "mouse"))
	send(announce(3, "1-2.1", mouse))
	check("mouse alone under a hub", 3, true)

	// Its keyboard comes long after, on another port of the hub: the mouse
	// waits with it, even refused, and cannot accept itself.
	wait(time.Minute)
	plug(usbKeyboard("1-2.3.1", "keyboard"))
	send(announce(4, "1-2.3.1", keyboard))
	check("mouse under the hub of a keyboard that waits", 3, false)
	check("keyboard that waits", 4, false)
	if m.Accept(refOf(m, "1-2.1")) == nil {
		t.Fatal("the mouse accepted by itself")
	}
	if err := m.Refuse(refOf(m, "1-2.3.1")); err != nil {
		t.Fatal(err)
	}
	check("mouse under the hub of a keyboard refused", 3, false)
	check("touch screen of the start, elsewhere", 2, true)
	check("keyboard of the start", 1, true)
	if err := m.Accept(refOf(m, "1-2.3.1")); err != nil {
		t.Fatal(err)
	}
	check("mouse under the hub of a keyboard accepted", 3, true)
	check("keyboard accepted", 4, true)

	// Unplugged then plugged in again, it waits again; unplugged, the mouse
	// serves again.
	send(removed(4))
	unplug("1-2.3.1")
	wait(time.Minute)
	plug(usbKeyboard("1-2.3.1", "keyboard"))
	send(announce(4, "1-2.3.1", keyboard))
	check("mouse under the hub of a keyboard plugged in again", 3, false)
	send(removed(4))
	unplug("1-2.3.1")
	check("mouse once the keyboard left", 3, true)

	// A security key under the hub, never accepted, holds nothing.
	wait(time.Minute)
	key := usbKeyboard("1-2.4", "key")
	key.Interfaces = []*usbvmv1.Interface{{Class: 0x0b}}
	plug(key)
	send(announce(5, "1-2.4", keyboard))
	check("mouse under the hub of a key", 3, true)

	// A mouse that comes within seconds of a keyboard that waits elsewhere
	// waits with it; one that comes long after does not.
	wait(time.Minute)
	plug(usbKeyboard("2-1", "keyboard2"))
	send(announce(6, "2-1", keyboard))
	wait(2 * time.Second)
	plug(usbKeyboard("3-4", "mouse2"))
	send(announce(7, "3-4", mouse))
	check("mouse that came with a keyboard that waits", 7, false)
	check("mouse under a hub without the keyboard", 3, true)
	check("touch screen of the start", 2, true)
	wait(time.Minute)
	plug(usbKeyboard("3-5", "mouse3"))
	send(announce(8, "3-5", mouse))
	check("mouse that came long after", 8, true)

	// The VM restarts and finds its devices one after the other: found
	// again while it settles, they did not come then, and the keyboard that
	// waits again holds no mouse elsewhere.
	m.set(false, nil)
	m.set(true, slices.DeleteFunc(slices.Clone(present), func(d *usbvmv1.Device) bool { return d.BusId == "2-1" || d.BusId == "3-4" }))
	wait(time.Second)
	m.set(true, present)
	check("keyboard found again", 6, false)
	check("mouse found again with a keyboard that waits", 7, true)
	if err := m.Accept(refOf(m, "2-1")); err != nil {
		t.Fatal(err)
	}
	check("keyboard accepted", 6, true)
}

// closedReplay tells when its input device leaves the session.
type closedReplay struct{ closed *int }

func (c closedReplay) replay([]*usbvmv1.InputEvent) error { return nil }
func (c closedReplay) close()                             { *c.closed++ }

// A keyboard accepted to unlock only whose key is pressed when the computer
// unlocks leaves the session: its release, which no longer passes, would
// leave the key pressed. At its next event, or without one (Recheck).
func TestInputLeavesPressed(t *testing.T) {
	for _, event := range []bool{true, false} {
		closed, locked := 0, true
		m := &Manager{Passes: allPass, newInput: func(usbvmv1.InputKind, []*usbvmv1.AbsAxis, func(uint32)) (replayer, error) {
			return closedReplay{&closed}, nil
		}, IsletsLocked: func() bool { return locked }}
		wait := fakeClock(m)
		m.set(true, nil)
		wait(bootCalm)
		m.set(true, []*usbvmv1.Device{usbKeyboard("1-1", "A")})
		if err := m.input(announce(3, "1-1", usbvmv1.InputKind_INPUT_KIND_KEYBOARD)); err != nil {
			t.Fatal(err)
		}
		if err := m.Accept(refOf(m, "1-1")); err != nil {
			t.Fatal(err)
		}
		if err := m.input(keys(3)); err != nil || m.inputs[3].replay == nil {
			t.Fatalf("accepted to unlock: %v, %v", err, m.inputs[3].replay)
		}
		m.Recheck()
		if closed != 0 {
			t.Fatal("stopped while still locked")
		}
		locked = false
		if event {
			release := &usbvmv1.InputEvents{Id: 3, Events: []*usbvmv1.InputEvent{{Type: evKey, Code: 30, Value: 0}, {Type: evSyn}}}
			if err := m.input(&usbvmv1.InputMessage{Body: &usbvmv1.InputMessage_Events{Events: release}}); err != nil {
				t.Fatal(err)
			}
		} else {
			m.Recheck()
		}
		if closed != 1 || m.inputs[3].replay != nil {
			t.Fatalf("event %t: a key stays pressed in the session", event)
		}
	}
}

// A USB 3 socket has a port for each speed, on two buses: a gadget that
// holds a hub shows its mouse on one and its keyboard on the other, whose
// numbers do not tell they go together. The mouse waits whichever is fast.
func TestPointerOtherSideOfSocket(t *testing.T) {
	const keyboard, mouse = usbvmv1.InputKind_INPUT_KIND_KEYBOARD, usbvmv1.InputKind_INPUT_KIND_MOUSE
	at := func(busID, serial string, kbps uint32) *usbvmv1.Device {
		d := usbKeyboard(busID, serial)
		d.SpeedKbps = kbps
		return d
	}
	for _, c := range []struct {
		name                string
		keyboard, mouse     string
		keyboardAt, mouseAt uint32
		held                bool
	}{
		{"fast mouse", "1-3.2", "2-3.1", 12_000, 5_000_000, true},
		{"fast keyboard", "2-7.1", "1-3.2", 10_000_000, 480_000, true},
		{"two sockets, ordinary speeds", "1-3.2", "2-3.1", 1_500, 12_000, false},
		{"two sockets, both fast", "2-1", "2-2", 5_000_000, 5_000_000, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			events := 0
			m := &Manager{Passes: allPass, newInput: func(usbvmv1.InputKind, []*usbvmv1.AbsAxis, func(uint32)) (replayer, error) {
				return fakeReplay{&events}, nil
			}}
			wait := fakeClock(m)
			m.set(true, nil)
			wait(bootCalm)
			pointer := at(c.mouse, "mouse", c.mouseAt)
			m.set(true, []*usbvmv1.Device{pointer})
			wait(time.Minute)
			m.set(true, []*usbvmv1.Device{pointer, at(c.keyboard, "keyboard", c.keyboardAt)})
			for _, msg := range []*usbvmv1.InputMessage{announce(1, c.mouse, mouse), announce(2, c.keyboard, keyboard), keys(1)} {
				if err := m.input(msg); err != nil {
					t.Fatal(err)
				}
			}
			if (events == 0) != c.held {
				t.Fatalf("%d events of the mouse, held %t wanted", events, c.held)
			}
			if err := m.Accept(refOf(m, c.keyboard)); err != nil {
				t.Fatal(err)
			}
			if err := m.input(keys(1)); err != nil || events == 0 {
				t.Fatalf("keyboard accepted: %v, %d events of the mouse", err, events)
			}
		})
	}
}
