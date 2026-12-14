package desktop

import (
	"testing"

	"github.com/osixia/atoll/ui/internal/bar"
)

func TestCompactViewSwitchKeepsWindowOnlyOnTheRightOfTheSameScreen(t *testing.T) {
	screens := []bar.Screen{{Name: "left"}, {Name: "right"}}
	for _, tc := range []struct {
		name    string
		visible bool
		view    View
		from    Device
		to      Device
		output  string
		stays   bool
	}{
		{"control to network", true, ViewMini, DeviceControl, DeviceConnection, "left", true},
		{"network to control", true, ViewMini, DeviceConnection, DeviceControl, "left", true},
		{"hidden", false, ViewMini, DeviceControl, DeviceUSB, "left", false},
		{"from the full view", true, ViewFull, DeviceControl, DeviceUSB, "left", false},
		{"other screen", true, ViewMini, DeviceControl, DeviceUSB, "right", false},
		{"to the islet chooser", true, ViewMini, DeviceControl, DeviceEnvironment, "left", false},
		{"from the islet chooser", true, ViewMini, DeviceEnvironment, DeviceControl, "left", false},
		{"from a send of files", true, ViewMini, DeviceFiles, DeviceControl, "left", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := &App{screens: screens, output: "left", visible: tc.visible, view: tc.view, device: tc.from}
			screen := a.viewOutput()
			a.output = tc.output
			if got := a.staysFor(tc.to, screen); got != tc.stays {
				t.Fatalf("stays = %t, want %t", got, tc.stays)
			}
		})
	}
}
