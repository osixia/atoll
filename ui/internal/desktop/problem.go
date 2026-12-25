package desktop

import (
	"slices"

	"github.com/osixia/atoll/ui/internal/about"
	"github.com/osixia/atoll/ui/internal/environments"
	"github.com/osixia/atoll/ui/internal/settings"
)

// problem is the first thing that goes wrong on the computer, for the
// banner of À propos and the anomaly of the bars alike (ARCHITECTURE.md
// 10.7), from what osixia-atoll-ui knows now, without asking anything: the
// agent and the guest gateway as it reaches them, the system VMs as the
// agent tells them in each response, and the elements only the report
// reads as it last found them.
func (a *App) problem(d settings.Snapshot) *about.Problem {
	var components []about.Component
	if latched := a.latched.Load(); latched != nil {
		components = slices.Clone(*latched)
	}
	in := about.Input{
		Online:      slices.ContainsFunc(d.Ethernet, func(e settings.EthernetInterface) bool { return e.Connected }) || d.WiFiRadio.Enabled && slices.ContainsFunc(d.Networks, func(n settings.Network) bool { return n.Active }),
		Airplane:    a.Preferences.Airplane().On || a.policy().RadiosNow().AirplaneImposed(),
		Unsupported: a.unsupportedLinux(),
	}
	if a.Gateway != nil {
		state := "unavailable"
		if a.Gateway.Connected() {
			state = "ready"
		}
		components = append(components, about.Component{ID: "osixia-atoll-guest-gateway", State: state})
	}
	if a.Agent != nil {
		state, tunnels := a.Agent.Snapshot()
		if !state.Available {
			components = append(components, about.Component{ID: "osixia-atoll-agent", State: "unavailable"})
		}
		in.SettingsUnread = state.SettingsUnread
		for _, h := range a.Agent.Health() {
			components = append(components, about.Component{ID: h.ID, State: h.State, Fingerprint: h.Fingerprint})
		}
		// The Bluetooth VM failing until it answers again, as its page
		// says.
		if bt := a.Agent.BluetoothVM(); bt.GetFailed() {
			components = append(components, about.Component{ID: "btvm", State: "failed"})
		}
		_, silent := a.Agent.IsletAnswers()
		for _, id := range silent {
			if e, ok := environments.Find(id); ok {
				in.Silent = append(in.Silent, about.Islet{ID: id, Name: e.Name})
			}
		}
		networkless, devices := a.isletFailures(d)
		for _, id := range networkless {
			if e, ok := environments.Find(id); ok {
				in.Networkless = append(in.Networkless, about.Islet{ID: id, Name: e.Name})
			}
		}
		for _, f := range devices {
			if e, ok := environments.Find(f.Islet); ok {
				in.Devices = append(in.Devices, about.IsletDevice{Islet: about.Islet{ID: f.Islet, Name: e.Name}, Device: f.Name})
			}
		}
		room := a.Agent.StorageRoom()
		in.Storage = about.Storage{Level: room.Level, Free: room.Free, OwnSpace: room.OwnSpace, Unreadable: room.Unreadable}
		in.TunnelsFailed = slices.ContainsFunc(tunnels, func(t settings.Tunnel) bool { return t.Link == "failed" })
	}
	in.Components = components
	return about.FirstProblem(in)
}

// latch keeps what the report read of the elements without events, and
// tells the bars and the page when it changed.
func (a *App) latch(r about.Report) {
	if r.CheckedAt == 0 {
		return
	}
	next := about.Latched(r)
	if previous := a.latched.Swap(&next); previous != nil && slices.EqualFunc(*previous, next, func(a, b about.Component) bool { return a.ID == b.ID && a.State == b.State }) {
		return
	}
	a.publishAll()
	a.emit("network:changed", false)
}
