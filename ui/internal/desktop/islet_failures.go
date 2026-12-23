package desktop

import (
	"slices"

	"github.com/osixia/atoll/ui/internal/agentclient"
	"github.com/osixia/atoll/ui/internal/environments"
	"github.com/osixia/atoll/ui/internal/settings"
)

// IsletDeviceFailure is a device that could not be given to the islet that
// waited for it, as a sentence names it
// (settings.Device.Label).
type IsletDeviceFailure struct {
	Islet string `json:"islet"`
	Name  string `json:"name"`
}

// isletFailures are what the open islets could not be given, as the bars,
// À propos and their pages show it (ARCHITECTURE.md 11.1).
func (a *App) isletFailures(d settings.Snapshot) (networkless []string, devices []IsletDeviceFailure) {
	if a.Agent == nil {
		return nil, nil
	}
	without, usb := a.Agent.IsletFailures()
	if len(without) == 0 && len(usb) == 0 {
		return nil, nil
	}
	_, silent := a.Agent.IsletAnswers()
	var open []string
	for _, s := range a.Environments.Statuses() {
		if s.State == environments.StateRunning || s.State == environments.StatePaused || s.State == environments.StateSaved {
			open = append(open, s.ID)
		}
	}
	return shownFailures(without, usb, open, silent, d.Devices)
}

// shownFailures keeps the failures of the open islets, but for a silent
// one, whose silence says it all; and, of the devices, those still plugged
// that the islet may have: one the policy refuses says so on its own, one
// given elsewhere or left on the computer is where the person wants it.
func shownFailures(without []string, usb []agentclient.IsletUSBFailure, open, silent []string, plugged []settings.Device) (networkless []string, devices []IsletDeviceFailure) {
	shown := func(id string) bool { return slices.Contains(open, id) && !slices.Contains(silent, id) }
	for _, id := range without {
		if shown(id) {
			networkless = append(networkless, id)
		}
	}
	for _, f := range usb {
		id := "usbvm-" + f.BusID
		if f.OfComputer {
			id = "usb-" + f.BusID
		}
		i := slices.IndexFunc(plugged, func(d settings.Device) bool { return d.ID == id })
		if i < 0 || !shown(f.Islet) {
			continue
		}
		d := plugged[i]
		if d.Refusal == "" && !d.Ignored && slices.Contains(d.Allowed, f.Islet) && (d.Attached == "" || d.Attached == f.Islet) {
			devices = append(devices, IsletDeviceFailure{Islet: f.Islet, Name: d.Label})
		}
	}
	return networkless, devices
}
