package usbvm

import (
	"testing"

	usbvmv1 "github.com/osixia/atoll/agent/internal/usbvmproto/v1"
)

func digitKeys(digits string) []*usbvmv1.InputEvent {
	codes := map[rune]uint32{'1': 2, '2': 3, '3': 4, '4': 5, '5': 6, '6': 7, '7': 8, '8': 9, '9': 10, '0': 11}
	var events []*usbvmv1.InputEvent
	for _, d := range digits {
		events = append(events, &usbvmv1.InputEvent{Type: evKey, Code: codes[d], Value: 1}, &usbvmv1.InputEvent{Type: evKey, Code: codes[d], Value: 0})
	}
	return events
}

func TestSharedKeyboardCode(t *testing.T) {
	var k KeyboardCode
	code := k.Code()
	if len(code) != codeDigits || k.Code() != code {
		t.Fatalf("code %q", code)
	}
	if k.Type(digitKeys(code[:3])) || k.Typed() != code[:3] {
		t.Fatalf("partial code: %q", k.Typed())
	}
	if !k.Type(digitKeys(code[3:])) {
		t.Fatal("code typed refused")
	}
	// Wrong codes: a new one each time, none after the last allowed.
	var w KeyboardCode
	for i := range MaxCodeFailures {
		first := w.Code()
		wrong := "000000"
		if first == wrong {
			wrong = "111111"
		}
		if w.Type(digitKeys(wrong)) {
			t.Fatal("wrong code accepted")
		}
		if i < MaxCodeFailures-1 && (w.Code() == "" || w.Failures() != i+1) {
			t.Fatalf("after %d failures: %q", i+1, w.Code())
		}
	}
	if w.Code() != "" {
		t.Fatal("still a code after too many failures")
	}
}
