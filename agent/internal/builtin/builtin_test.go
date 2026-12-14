package builtin

import (
	"encoding/binary"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func device(t *testing.T, root, name, bus, keys string) {
	t.Helper()
	for path, data := range map[string]string{filepath.Join(name, "id", "bustype"): bus, filepath.Join(name, "capabilities", "key"): keys} {
		p := filepath.Join(root, path)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(data+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

// A keyboard of PS/2 is one; a USB one, the power button, a virtual one
// are not.
func TestKeyboard(t *testing.T) {
	old := Root
	t.Cleanup(func() { Root = old })
	Root = t.TempDir()
	// The bitmap of an AT keyboard, as a laptop gives it.
	const at = "402000000 3803078f800d001 feffffdfffefffff fffffffffffffffe"
	device(t, Root, "input0", "0019", "10000000000000 0") // power button
	device(t, Root, "input3", "0003", at)                 // USB
	device(t, Root, "input9", "0006", at)                 // uinput
	device(t, Root, "input4", "0011", "0")                // PS/2 without keys
	if Keyboard() {
		t.Fatal("a keyboard of its own")
	}
	device(t, Root, "input5", "0011", at)
	if !Keyboard() {
		t.Fatal("the PS/2 keyboard missed")
	}
	Root = filepath.Join(t.TempDir(), "none")
	if Keyboard() {
		t.Fatal("without sysfs")
	}
}

func TestHasKeys(t *testing.T) {
	for bitmap, want := range map[string]bool{
		"":                   false,
		"zz":                 false,
		"fffffffffffffffe":   true,
		"1 fffffffffffffffe": true,
		"ffffffff":           false, // 32 bits: up to key 31, no Z
		"1fff ffffffff":      true,
		"1fffffff fffffffe":  true, // 64 bits words
		"10000000000000 0":   false,
	} {
		if got := hasKeys(bitmap); got != want {
			t.Errorf("%q: %v", bitmap, got)
		}
	}
}

// The lid switch is found by its name; without one, never closed.
func TestLidEvent(t *testing.T) {
	old := Root
	t.Cleanup(func() { Root = old })
	Root = t.TempDir()
	if lidEvent() != "" || FollowLid(t.Context(), nil).Closed() {
		t.Fatal("a lid without switch")
	}
	for path, data := range map[string]string{"input1/name": "Lid Switch\n", "input1/event1/dev": "13:65\n", "input2/name": "Power Button\n", "input2/event2/dev": "13:66\n"} {
		p := filepath.Join(Root, path)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(data), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if got := lidEvent(); got != "event1" {
		t.Fatalf("lid event %q", got)
	}
}

func TestLidReadEvents(t *testing.T) {
	event := func(kind, code uint16, value uint32) []byte {
		b := make([]byte, 24)
		binary.LittleEndian.PutUint16(b[16:], kind)
		binary.LittleEndian.PutUint16(b[18:], code)
		binary.LittleEndian.PutUint32(b[20:], value)
		return b
	}
	lid := &Lid{}
	var changes []bool
	changed := func(closed bool) {
		if lid.Closed() != closed {
			t.Fatal("callback before the state changed")
		}
		changes = append(changes, closed)
	}
	lid.readEvents(slices.Concat(
		event(0x01, 0, 1), // EV_KEY
		event(0x05, 1, 1), // Another switch
	), changed)
	if lid.Closed() || len(changes) != 0 {
		t.Fatal("unrelated events changed the lid state")
	}
	lid.readEvents(slices.Concat(
		event(0x05, 0, 1),      // Closed
		event(0x05, 0, 1),      // Duplicate
		event(0x05, 0, 0),      // Open
		event(0x05, 0, 1)[:23], // Incomplete record
	), changed)
	if !slices.Equal(changes, []bool{true, false}) || lid.Closed() {
		t.Fatalf("changes %v, closed %t", changes, lid.Closed())
	}
	lid.readEvents(event(0x05, 0, 1), nil)
	if !lid.Closed() {
		t.Fatal("lid state lost without a callback")
	}
}
