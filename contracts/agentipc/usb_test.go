package agentipc

import "testing"

func TestUSBSocket(t *testing.T) {
	if got := USBSocket("1-2.3"); got != "/run/osixia-atoll/usb/1-2.3.sock" {
		t.Fatalf("got %q", got)
	}
}
