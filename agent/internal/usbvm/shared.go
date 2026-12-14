package usbvm

import (
	"crypto/subtle"

	usbvmv1 "github.com/osixia/atoll/agent/internal/usbvmproto/v1"
)

// The pieces of the relay of the keyboards and mice the Bluetooth VM uses
// too (ARCHITECTURE.md 11.6.4): the same input devices on the host, checked
// event by event against the kind of the device, and the same code typed on
// a keyboard to accept it. The relay of the USB VM itself is unchanged.

// Replayer replays on the host the events of an input device of a VM.
type Replayer interface {
	Replay([]*usbvmv1.InputEvent) error
	Close()
}

type exported struct{ v *virtualInput }

func (e exported) Replay(events []*usbvmv1.InputEvent) error { return e.v.replay(events) }
func (e exported) Close()                                    { e.v.close() }

// NewVirtualInput creates the input device of the host of a keyboard, a
// mouse or a touch screen of a VM; leds receives the lights the session
// sets on a keyboard.
func NewVirtualInput(kind usbvmv1.InputKind, axes []*usbvmv1.AbsAxis, leds func(uint32)) (Replayer, error) {
	v, err := newVirtualInput(kind, axes, leds)
	if err != nil {
		return nil, err
	}
	return exported{v}, nil
}

// KeyboardCode is the code that accepts a keyboard that waits, typed on it:
// six digits, a new code after each wrong one, none after MaxCodeFailures,
// as for the keyboards of the USB VM (keycode.go).
type KeyboardCode struct {
	code     string
	typed    []byte
	failures int
}

// MaxCodeFailures is the number of wrong codes after which only a click
// accepts a keyboard.
const MaxCodeFailures = maxCodeFailures

// Code is the code to type, drawn when needed; empty after too many wrong
// codes.
func (k *KeyboardCode) Code() string {
	if k.failures >= maxCodeFailures {
		return ""
	}
	if k.code == "" {
		k.code = newCode()
	}
	return k.code
}

// Typed is what was typed of the code so far; Failures the wrong codes.
func (k *KeyboardCode) Typed() string { return string(k.typed) }
func (k *KeyboardCode) Failures() int { return k.failures }

// Type reads the keys a waiting keyboard typed, which never reach the
// host, and tells whether they typed its code.
func (k *KeyboardCode) Type(events []*usbvmv1.InputEvent) (accepted bool) {
	code := k.Code()
	if code == "" {
		return false
	}
	for _, e := range events {
		if e.Type != evKey || e.Value != 1 {
			continue
		}
		switch {
		case keyDigits[e.Code] != 0:
			k.typed = append(k.typed, keyDigits[e.Code])
		case e.Code == keyBackspace:
			if len(k.typed) > 0 {
				k.typed = k.typed[:len(k.typed)-1]
			}
		}
		if len(k.typed) < codeDigits {
			continue
		}
		if subtle.ConstantTimeCompare(k.typed, []byte(code)) == 1 {
			k.typed = nil
			return true
		}
		k.failures++
		k.code, k.typed = "", nil
		if code = k.Code(); code == "" {
			return false
		}
	}
	return false
}
