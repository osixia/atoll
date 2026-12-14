package vminput

import (
	"testing"

	"github.com/osixia/atoll/agent/internal/usbvm"
)

// osixia-atoll-agent reads the input of both VMs within the bound of the USB VM.
func TestFrameBound(t *testing.T) {
	if maxFrame != usbvm.MaxFrame {
		t.Fatalf("maxFrame %d, usbvm.MaxFrame %d", maxFrame, usbvm.MaxFrame)
	}
}
