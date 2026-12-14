package usbvm

import "testing"

func TestCheckFile(t *testing.T) {
	for _, ok := range []struct{ busID, path string }{{"1-1", "sda1/logo.png"}, {"2-1.3", "sdb/Clés/wg 1.conf"}} {
		if err := checkFile(ok.busID, ok.path); err != nil {
			t.Errorf("%s %s: %v", ok.busID, ok.path, err)
		}
	}
	for _, bad := range []struct{ busID, path string }{
		{"1-1", "logo.png"}, {"1-1", "sda1/../etc/passwd"}, {"1-1", "sda1/a/../../b"}, {"1-1", "sda1//b"},
		{"1-1", "/sda1/b"}, {"1-1", "sda1/b\nc"}, {"x", "sda1/b"}, {"1-1", "sda1/."}, {"1-1", "sda1/"},
	} {
		if err := checkFile(bad.busID, bad.path); err == nil {
			t.Errorf("%s %q accepted", bad.busID, bad.path)
		}
	}
}
