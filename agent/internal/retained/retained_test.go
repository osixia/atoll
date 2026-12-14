package retained

import (
	"os"
	"path/filepath"
	"testing"
)

// Retained by two persons, a keyboard stays until both forget it; each
// sees only theirs, never the others; read back as kept, bounded.
func TestRetainForget(t *testing.T) {
	path := filepath.Join(t.TempDir(), "retained.json")
	s := Open(path)
	const kbd = "046d:c31c:ABC123"
	if s.Any(USB, true) {
		t.Fatal("retained at first")
	}
	if err := s.Retain(USB, kbd, "Logitech\x00 K120", true, "alice"); err != nil {
		t.Fatal(err)
	}
	if err := s.Retain(USB, kbd, "", false, "bob"); err != nil {
		t.Fatal(err)
	}
	if err := s.Retain(Bluetooth, "AA:BB:CC:DD:EE:02", "", false, "bob"); err != nil {
		t.Fatal(err)
	}
	for name, bad := range map[string]func() error{
		"identity":   func() error { return s.Retain(USB, "not:an:identity", "", true, "alice") },
		"address":    func() error { return s.Retain(Bluetooth, "aa:bb:cc:dd:ee:02", "", true, "alice") },
		"person":     func() error { return s.Retain(USB, kbd, "", true, "Alice/..") },
		"kind":       func() error { return s.Retain("ps2", kbd, "", true, "alice") },
		"serial ':'": func() error { return s.Retain(USB, "046d:c31c:A:B", "", true, "alice") },
	} {
		if bad() == nil {
			t.Errorf("%s: retained", name)
		}
	}
	if !s.Any(USB, true) || !s.Any(Bluetooth, false) || s.Any(Bluetooth, true) || !s.Has(USB, kbd) {
		t.Fatal("not retained")
	}
	if of := s.Of("alice"); len(of) != 1 || of[0].Name != "Logitech K120" || of[0].Persons != nil || !of[0].Keyboard {
		t.Fatalf("alice: %+v", of)
	}
	if st, err := os.Stat(path); err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("file: %v, %v", st, err)
	}
	read := Open(path)
	if len(read.Of("bob")) != 2 {
		t.Fatalf("read back: %+v", read.devices)
	}
	if gone, err := s.Forget(USB, kbd, "alice"); gone || err != nil || !s.Has(USB, kbd) {
		t.Fatalf("forgotten by alice alone: %v, %v", gone, err)
	}
	if gone, _ := s.Forget(USB, kbd, "alice"); gone {
		t.Fatal("forgotten twice")
	}
	if gone, err := s.Forget(USB, kbd, "bob"); !gone || err != nil || s.Has(USB, kbd) {
		t.Fatalf("forgotten by all: %v, %v", gone, err)
	}
	if Open(path).Has(USB, kbd) {
		t.Fatal("forgotten, still in the file")
	}
	// Bounded: the oldest goes.
	for i := 0; i < maxDevices+3; i++ {
		id := "046d:c31c:" + string(rune('a'+i%26)) + string(rune('a'+i/26))
		if err := s.Retain(USB, id, "", false, "carol"); err != nil {
			t.Fatal(err)
		}
	}
	if n := len(s.Of("carol")); n > maxDevices {
		t.Fatalf("%d devices", n)
	}
}

// A file not valid gives no list, never an error that stops osixia-atoll-agent.
func TestOpenNotValid(t *testing.T) {
	path := filepath.Join(t.TempDir(), "retained.json")
	for _, data := range []string{"{", `[{"kind":"usb","id":"x","persons":["a"]}]`, `[{"kind":"usb","id":"046d:c31c:A","persons":[]}]`} {
		if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
		if s := Open(path); len(s.devices) != 0 {
			t.Fatalf("%s: %+v", data, s.devices)
		}
	}
}
