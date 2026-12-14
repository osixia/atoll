package preferences

import (
	"path/filepath"
	"testing"
)

// The islet a device last served survives a restart; what is not an
// identity or an islet is not kept.
func TestDeviceLast(t *testing.T) {
	path := filepath.Join(t.TempDir(), "preferences.json")
	s := Load(path)
	if err := s.SetDeviceLast("bluetooth:38:42:0B:0F:10:B0", "islet-1"); err != nil {
		t.Fatal(err)
	}
	_ = s.SetDeviceLast("../etc", "islet-1")
	_ = s.SetDeviceLast("usb:1234:5678:", "")
	got := Load(path).DeviceLast()
	if len(got) != 1 || got["bluetooth:38:42:0B:0F:10:B0"] != "islet-1" {
		t.Fatalf("%v", got)
	}
	if err := s.SetDeviceLast("bluetooth:38:42:0B:0F:10:B0", ""); err != nil {
		t.Fatal(err)
	}
	if got := Load(path).DeviceLast(); len(got) != 0 {
		t.Fatalf("forgotten device kept: %v", got)
	}
}

// An islet that leaves takes its devices with it: another one taking its
// identifier later receives none of them.
func TestForgetDeviceLast(t *testing.T) {
	path := filepath.Join(t.TempDir(), "preferences.json")
	s := Load(path)
	_ = s.SetDeviceLast("usb:1234:5678:", "islet-1")
	_ = s.SetDeviceLast("usb:1234:9999:", "islet-2")
	if err := s.Forget("islet-1"); err != nil {
		t.Fatal(err)
	}
	if got := Load(path).DeviceLast(); len(got) != 1 || got["usb:1234:9999:"] != "islet-2" {
		t.Fatalf("%v", got)
	}
}
