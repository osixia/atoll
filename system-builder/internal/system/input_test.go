package system

import (
	"os"
	"strings"
	"testing"
)

// The compositor leaves the USB keyboards and mice to osixia-atoll-agent on
// an installed system alone: the installation, which has no agent, would
// have none (ARCHITECTURE.md 11.6.1, « Quels contrôleurs »).
func TestUSBInputOfInstallation(t *testing.T) {
	raw, err := os.ReadFile("../../../debian/osixia-atoll-station.udev")
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, line := range strings.Split(string(raw), "\n") {
		if strings.HasPrefix(line, "#") || !strings.Contains(line, `ENV{LIBINPUT_IGNORE_DEVICE}="1"`) {
			continue
		}
		found = true
		if !strings.Contains(line, `SUBSYSTEMS=="usb"`) || !strings.Contains(line, `IMPORT{cmdline}!="`+InstallFlag+`"`) {
			t.Errorf("rule not kept to the USB devices of an installed system: %s", line)
		}
	}
	if !found {
		t.Error("no rule keeps the USB keyboards from the compositor")
	}
}
