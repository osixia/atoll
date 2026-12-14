package protocoltest

import "testing"

func TestGuestClipboardSignalsAndLeaseIsolation(t *testing.T) {
	if failure := checkProtocol(); failure != "" {
		t.Fatal(failure)
	}
}
