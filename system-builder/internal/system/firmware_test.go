package system

import (
	"slices"
	"testing"
)

// Without the firmware of its card, an AMD computer shows nothing, from the
// installation on (ARCHITECTURE.md 13.3).
func TestGraphicsFirmware(t *testing.T) {
	if !slices.Contains(basePackages, "firmware-amd-graphics") {
		t.Error("the system has no firmware for AMD graphics")
	}
}
