package about

// Problem is the first thing that goes wrong on the computer: what the
// banner of the page À propos says, and, when Bad, the anomaly of the bars
// (ARCHITECTURE.md 10.7). Both read it from FirstProblem only.
type Problem struct {
	// Kind is broken (an element in failure or that does not answer),
	// blocked (libvirt no longer answers, no VM starts nor stops),
	// modules (the lock of the modules not set, on our ISO), apparmor
	// (AppArmor off, in an added session),
	// islets (refused by osixia-atoll-agent), missing (the network of the
	// islets not installed), airplane, offline, tunnels (a private network
	// in failure), network-unread (the settings of the network of the person
	// do not read, their islets without network), islet (an open islet that does not answer),
	// islet-network (its network could not be plugged), islet-device (a
	// device could not be given to it), storage-full (almost no room left,
	// the islets paused), journal (the journal of the computer no longer
	// written), storage-low (little left), storage-unread (it
	// cannot be read), returned (back to the version before, recent changes
	// lost) or unsupported (a Linux this version does not declare).
	Kind string `json:"kind"`
	// Of broken: the element, its name and its state, failed or
	// unavailable. Of the kinds of an islet: its identifier and its name.
	Component string `json:"component,omitempty"`
	Name      string `json:"name,omitempty"`
	State     string `json:"state,omitempty"`
	// Of islet-device: the name of the device.
	Device string `json:"device,omitempty"`
	// Of storage-low and storage-full: the bytes left, and whether the space
	// of the person has less than the computer.
	Free     uint64 `json:"free,omitempty"`
	OwnSpace bool   `json:"ownSpace,omitempty"`
	// Bad: a grave problem, not a mere state such as the airplane mode.
	Bad bool `json:"bad"`
}

// Input is what FirstProblem reads: the elements of the computer with
// their state (Component.ID, State, Fingerprint), as osixia-atoll-ui last
// knew them, and the states of the computer.
type Input struct {
	Components    []Component
	Airplane      bool
	Online        bool
	TunnelsFailed bool
	// SettingsUnread: the settings of the network of the person do not read
	// (ARCHITECTURE.md 9).
	SettingsUnread bool
	Unsupported    bool
	// Silent are the open islets that do not answer (ARCHITECTURE.md 11.1).
	Silent []Islet
	// Networkless are those whose network could not be plugged, Devices
	// the devices that could not be given.
	Networkless []Islet
	Devices     []IsletDevice
	Storage     Storage
}

// Storage is the room left on the computer (ARCHITECTURE.md 11.2.3): Level
// "", "low" or "full".
type Storage struct {
	Level      string
	Free       uint64
	OwnSpace   bool
	Unreadable bool
}

// Islet names an islet.
type Islet struct{ ID, Name string }

// IsletDevice names a device and the islet that did not get it.
type IsletDevice struct {
	Islet  Islet
	Device string
}

// Grave tells a grave problem, the anomaly of the bars; false without one.
func (p *Problem) Grave() bool { return p != nil && p.Bad }

// names are those of the elements the inventory does not list.
var names = map[string]string{"btvm": "Bluetooth"}

// FirstProblem orders the problems as the page says them: the grave ones
// first, so that a mere state never hides one, the computer blocked, the protection of the
// computer, then its network, its private networks, the settings of the
// network of the person that do not read, its devices and its
// sound, then almost no room left, an islet that does not answer, its
// network, its devices, then little room left; then the mere states, the airplane mode, no network, and last a Linux whose version this version of Atoll
// does not declare (ARCHITECTURE.md 13.3). nil when all goes well.
func FirstProblem(in Input) *Problem {
	find := func(id string) *Component {
		for i := range in.Components {
			if in.Components[i].ID == id {
				return &in.Components[i]
			}
		}
		return nil
	}
	broken := func(ids ...string) *Problem {
		for _, id := range ids {
			c := find(id)
			if c == nil || c.State != "failed" && c.State != "unavailable" {
				continue
			}
			name := c.Name
			if name == "" {
				name = nameOf(id)
			}
			return &Problem{Kind: "broken", Component: id, Name: name, State: c.State, Bad: true}
		}
		return nil
	}
	if p := broken("osixia-atoll-agent"); p != nil {
		return p
	}
	// Libvirt no longer answers: every VM it keeps from starting follows
	// from it, and only a restart helps (ARCHITECTURE.md 10.7, « Ordinateur
	// bloqué »).
	if c := find("libvirt"); c != nil && c.State == "failed" {
		return &Problem{Kind: "blocked", Bad: true}
	}
	// On our ISO, the lock of the modules not set: any module may still be
	// loaded until the restart (ARCHITECTURE.md 6.0.1).
	if c := find("modules"); c != nil && c.State == "failed" {
		return &Problem{Kind: "modules", Bad: true}
	}
	// In an added session, AppArmor off on the Linux of the person: the
	// islets open, their programs without their profile (ARCHITECTURE.md
	// 10, « Profils AppArmor d’Atoll »).
	if c := find("apparmor"); c != nil && c.State == "failed" {
		return &Problem{Kind: "apparmor", Bad: true}
	}
	// The agent refuses every islet: a setting of this computer gives the
	// account of the session too much on them (ARCHITECTURE.md 11.1).
	if c := find("islets"); c != nil && c.State == "failed" {
		return &Problem{Kind: "islets", Bad: true}
	}
	// The VPN VM or the firewall VM without its image, which no restart
	// brings: the islets run without network (ARCHITECTURE.md 11.6.5).
	for _, id := range []string{"fwvm", "vpnvm"} {
		if c := find(id); c != nil && c.State == "unavailable" && c.Fingerprint == "" {
			return &Problem{Kind: "missing", Bad: true}
		}
	}
	if p := broken("fwvm", "netvm", "NetworkManager", "osixia-atoll-guest-gateway"); p != nil {
		return p
	}
	if p := broken("vpnvm"); p != nil {
		return p
	}
	// A private network failing without network, or in airplane mode,
	// follows from it: no problem of its own.
	if !in.Airplane && in.Online && in.TunnelsFailed {
		return &Problem{Kind: "tunnels", Bad: true}
	}
	if in.SettingsUnread {
		return &Problem{Kind: "network-unread", Bad: true}
	}
	if p := broken("usbvm", "btvm", "bluetooth", "pipewire", "upower"); p != nil {
		return p
	}
	storage := func(kind string) *Problem {
		return &Problem{Kind: kind, Free: in.Storage.Free, OwnSpace: in.Storage.OwnSpace, Bad: true}
	}
	// The islets are paused for it: before what one of them lacks.
	if in.Storage.Level == "full" {
		return storage("storage-full")
	}
	// The authenticated disk refused a sector, damaged or changed
	// (ARCHITECTURE.md 6.0.1): before the journal, which it may stop.
	if c := find("disk"); c != nil && c.State == "failed" {
		return &Problem{Kind: "disk", Bad: true}
	}
	// The journal no longer keeps anything (ARCHITECTURE.md 13.2): after a
	// disk without room, which may cause it.
	if c := find("journal"); c != nil && c.State == "failed" {
		return &Problem{Kind: "journal", Bad: true}
	}
	// After every problem of the computer: an islet causes this one by
	// keeping silent, and never hides another (ARCHITECTURE.md 10.7).
	if len(in.Silent) != 0 {
		return &Problem{Kind: "islet", Component: in.Silent[0].ID, Name: in.Silent[0].Name, Bad: true}
	}
	if len(in.Networkless) != 0 {
		return &Problem{Kind: "islet-network", Component: in.Networkless[0].ID, Name: in.Networkless[0].Name, Bad: true}
	}
	if len(in.Devices) != 0 {
		d := in.Devices[0]
		return &Problem{Kind: "islet-device", Component: d.Islet.ID, Name: d.Islet.Name, Device: d.Device, Bad: true}
	}
	if in.Storage.Level == "low" {
		return storage("storage-low")
	}
	if in.Storage.Unreadable {
		return &Problem{Kind: "storage-unread", Bad: true}
	}
	// Back to the version before, some of what changed since was lost
	// (ARCHITECTURE.md 13.3): over, and told for days, so after what
	// still goes wrong.
	if c := find("state"); c != nil && c.State == "failed" {
		return &Problem{Kind: "returned", Bad: true}
	}
	if in.Airplane {
		return &Problem{Kind: "airplane"}
	}
	// No network, out of reach of any known one: a state, which the
	// network icon of the bar shows already.
	if !in.Online {
		return &Problem{Kind: "offline"}
	}
	if in.Unsupported {
		return &Problem{Kind: "unsupported"}
	}
	return nil
}

func nameOf(id string) string {
	for _, c := range inventory() {
		if c.ID == id {
			return c.Name
		}
	}
	return names[id]
}

// Latched are the elements only the report reads, without any event to
// follow them (ARCHITECTURE.md 10.7, « Limite »): their state stays as the
// last report found it.
func Latched(r Report) []Component {
	var out []Component
	for _, c := range r.Components {
		switch c.ID {
		case "islets", "NetworkManager", "pipewire", "bluetooth", "upower":
			out = append(out, Component{ID: c.ID, Name: c.Name, State: c.State})
		}
	}
	return out
}
