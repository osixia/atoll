package usbvm

import (
	"testing"

	usbvmv1 "github.com/osixia/atoll/agent/internal/usbvmproto/v1"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
)

// press types text on the keyboard id: digits of the top row, "k" before a
// digit for the keypad, "<" for Backspace.
func press(m *Manager, id uint32, text string) {
	top := map[byte]uint32{'1': 2, '2': 3, '3': 4, '4': 5, '5': 6, '6': 7, '7': 8, '8': 9, '9': 10, '0': 11}
	pad := map[byte]uint32{'1': 79, '2': 80, '3': 81, '4': 75, '5': 76, '6': 77, '7': 71, '8': 72, '9': 73, '0': 82}
	keypad := false
	for i := 0; i < len(text); i++ {
		var code uint32
		switch c := text[i]; {
		case c == 'k':
			keypad = true
			continue
		case c == '<':
			code = keyBackspace
		case keypad:
			code = pad[c]
		default:
			code = top[c]
		}
		keypad = false
		_ = m.input(&usbvmv1.InputMessage{Body: &usbvmv1.InputMessage_Events{Events: &usbvmv1.InputEvents{Id: id,
			Events: []*usbvmv1.InputEvent{{Type: evKey, Code: code, Value: 1}, {Type: evSyn}, {Type: evKey, Code: code, Value: 0}, {Type: evSyn}}}}})
	}
}

func TestKeyboardCode(t *testing.T) {
	replayed := 0
	m := &Manager{Passes: allPass, newInput: func(usbvmv1.InputKind, []*usbvmv1.AbsAxis, func(uint32)) (replayer, error) {
		return fakeReplay{&replayed}, nil
	}}
	wait := fakeClock(m)
	m.set(true, nil)
	wait(bootCalm)
	m.set(true, []*usbvmv1.Device{usbKeyboard("1-2", "B")})
	if err := m.input(announce(5, "1-2", usbvmv1.InputKind_INPUT_KIND_KEYBOARD)); err != nil {
		t.Fatal(err)
	}
	code := func() string {
		m.mu.Lock()
		defer m.mu.Unlock()
		return m.codeOf("1-2")
	}
	state := func() agentv1.InputState {
		m.mu.Lock()
		defer m.mu.Unlock()
		return m.inputState("1-2")
	}
	first := code()
	if len(first) != codeDigits || code() != first {
		t.Fatalf("code %q, then %q", first, code())
	}

	// A wrong code: another is drawn, nothing reaches the host.
	wrong := "000000"
	if first == wrong {
		wrong = "111111"
	}
	press(m, 5, wrong)
	if code() == first || state() != agentv1.InputState_INPUT_STATE_WAITING || replayed != 0 {
		t.Fatalf("after a wrong code: %q, %s, %d replayed", code(), state(), replayed)
	}
	// The right one, on the keypad, with a correction.
	c := code()
	typed := "9<"
	for i := range c {
		typed += "k" + c[i:i+1]
	}
	press(m, 5, typed)
	if state() != agentv1.InputState_INPUT_STATE_ACCEPTED || replayed != 0 {
		t.Fatalf("after the right code: %s, %d replayed", state(), replayed)
	}

	// Stopped, it is accepted again by a new code.
	if err := m.Refuse(refOf(m, "1-2")); err != nil {
		t.Fatal(err)
	}
	if state() != agentv1.InputState_INPUT_STATE_REFUSED || code() == "" || code() == c {
		t.Fatalf("stopped: %s, code %q", state(), code())
	}
	press(m, 5, code())
	if state() != agentv1.InputState_INPUT_STATE_ACCEPTED {
		t.Fatalf("stopped, then its code: %s", state())
	}

	// Too many wrong codes: no more code, a click still accepts it.
	if err := m.Refuse(refOf(m, "1-2")); err != nil {
		t.Fatal(err)
	}
	for range maxCodeFailures {
		next := "000000"
		if code() == next {
			next = "111111"
		}
		press(m, 5, next)
	}
	if code() != "" || state() != agentv1.InputState_INPUT_STATE_REFUSED {
		t.Fatalf("after %d wrong codes: %q, %s", maxCodeFailures, code(), state())
	}
	if err := m.Accept(refOf(m, "1-2")); err != nil {
		t.Fatal(err)
	}
	// Plugged in again, it starts afresh.
	m.set(true, nil)
	m.set(true, []*usbvmv1.Device{usbKeyboard("1-2", "B")})
	if code() == "" {
		t.Fatal("plugged in again, no code")
	}
}

// A keyboard present at the start, stopped, is accepted again by its code.
func TestKeyboardCodeAfterStop(t *testing.T) {
	replayed := 0
	m := &Manager{Passes: allPass, newInput: func(usbvmv1.InputKind, []*usbvmv1.AbsAxis, func(uint32)) (replayer, error) {
		return fakeReplay{&replayed}, nil
	}}
	m.set(true, []*usbvmv1.Device{usbKeyboard("1-2", "B")})
	_ = m.input(announce(3, "1-2", usbvmv1.InputKind_INPUT_KIND_KEYBOARD))
	if err := m.Refuse(refOf(m, "1-2")); err != nil {
		t.Fatal(err)
	}
	m.mu.Lock()
	code := m.codeOf("1-2")
	m.mu.Unlock()
	press(m, 3, code)
	m.mu.Lock()
	defer m.mu.Unlock()
	if s := m.inputState("1-2"); s != agentv1.InputState_INPUT_STATE_ACCEPTED {
		t.Fatalf("state %s, typed %q", s, m.admissions["1-2"].typed)
	}
}
