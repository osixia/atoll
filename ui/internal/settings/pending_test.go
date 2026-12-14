package settings

import "testing"

// A smartcard reader with a keyboard goes whole to an islet: it is asked
// about there, never as a keyboard on the computer, and ignoring it ends
// its question; a keyboard alone is asked about on the computer.
func TestKeyboardQuestion(t *testing.T) {
	keyboard := Device{Kind: KindKeyboard, Bus: BusUSB, Connected: true, Waiting: true}
	if !keyboard.AsksKeyboard() || !keyboard.Pending() {
		t.Fatalf("keyboard alone: asks %v, pending %v", keyboard.AsksKeyboard(), keyboard.Pending())
	}
	reader := Device{Kind: KindSmartcard, Bus: BusUSB, Connected: true, Waiting: true, Allowed: []string{"Perso"}}
	if reader.AsksKeyboard() || !reader.Pending() {
		t.Fatalf("reader: asks %v, pending %v", reader.AsksKeyboard(), reader.Pending())
	}
	reader.Ignored = true
	if reader.Pending() {
		t.Fatal("ignored reader still pending")
	}
	reader.Ignored, reader.Attached = false, "Perso"
	if reader.Pending() {
		t.Fatal("attached reader still pending")
	}
}
