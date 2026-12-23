package desktop

import (
	"slices"
	"testing"

	"github.com/osixia/atoll/ui/internal/agentclient"
	"github.com/osixia/atoll/ui/internal/settings"
)

func TestShownFailures(t *testing.T) {
	const a, b, quiet, off = "islet-1", "islet-2", "islet-3", "islet-4"
	stick := settings.Device{ID: "usbvm-1-2", Name: "Stockage USB", Label: "Stockage USB", Allowed: []string{a, b, quiet, off}}
	with := func(change func(*settings.Device)) settings.Device { d := stick; change(&d); return d }
	for name, c := range map[string]struct {
		failure agentclient.IsletUSBFailure
		device  settings.Device
		want    bool
	}{
		"plugged":              {agentclient.IsletUSBFailure{Islet: a, BusID: "1-2"}, stick, true},
		"told given meanwhile": {agentclient.IsletUSBFailure{Islet: a, BusID: "1-2"}, with(func(d *settings.Device) { d.Attached = a }), true},
		"of the computer":      {agentclient.IsletUSBFailure{Islet: a, BusID: "1-2", OfComputer: true}, with(func(d *settings.Device) { d.ID = "usb-1-2" }), true},
		"on the other side":    {agentclient.IsletUSBFailure{Islet: a, BusID: "1-2", OfComputer: true}, stick, false},
		"unplugged":            {agentclient.IsletUSBFailure{Islet: a, BusID: "1-3"}, stick, false},
		"given elsewhere":      {agentclient.IsletUSBFailure{Islet: a, BusID: "1-2"}, with(func(d *settings.Device) { d.Attached = b }), false},
		"left on the computer": {agentclient.IsletUSBFailure{Islet: a, BusID: "1-2"}, with(func(d *settings.Device) { d.Ignored = true }), false},
		"refused":              {agentclient.IsletUSBFailure{Islet: a, BusID: "1-2"}, with(func(d *settings.Device) { d.Refusal = "refusé" }), false},
		"not for this islet":   {agentclient.IsletUSBFailure{Islet: a, BusID: "1-2"}, with(func(d *settings.Device) { d.Allowed = []string{b} }), false},
		"silent islet":         {agentclient.IsletUSBFailure{Islet: quiet, BusID: "1-2"}, stick, false},
		"closed islet":         {agentclient.IsletUSBFailure{Islet: off, BusID: "1-2"}, stick, false},
	} {
		_, got := shownFailures(nil, []agentclient.IsletUSBFailure{c.failure}, []string{a, b, quiet}, []string{quiet}, []settings.Device{c.device})
		if c.want != slices.Equal(got, []IsletDeviceFailure{{Islet: c.failure.Islet, Name: "Stockage USB"}}) || !c.want && got != nil {
			t.Errorf("%s: %v", name, got)
		}
	}
	if got, _ := shownFailures([]string{a, quiet, off, b}, nil, []string{a, b, quiet}, []string{quiet}, nil); !slices.Equal(got, []string{a, b}) {
		t.Error(got)
	}
}
