// Package power describes the host power supply and energy profiles
// (ARCHITECTURE.md 10.3), and reads them from UPower and power-profiles-daemon
// on the system bus.
package power

// Power sources.
const (
	SourceMains   = "mains"
	SourceBattery = "battery"
	SourceUPS     = "ups"
)

// Battery is the reserve of a laptop or a UPS. OnMains tells whether external
// power is present; Low whether, on battery, the charge is at the warning of
// the computer or under (ARCHITECTURE.md 10.3) or, without a known warning,
// at the warning level of the system. Minutes is the estimate: on battery, until the
// threshold (until empty without a known threshold); while charging, until
// full; zero when unknown. Measured is false when the charge is unknown: it
// is then never shown as zero.
type Battery struct {
	Percentage int    `json:"percentage"`
	Measured   bool   `json:"measured"`
	Status     string `json:"status"`
	Charging   bool   `json:"charging"`
	OnMains    bool   `json:"onMains"`
	Low        bool   `json:"low"`
	Minutes    int    `json:"minutes"`
	// Health compares full-charge energy with original design energy, 0–100.
	// Nil means unavailable; it is independent of the current charge.
	Health *int `json:"health"`
}

// UPS is what osixia-atoll-agent says of a UPS the USB VM reads, which UPower
// does not see (ARCHITECTURE.md 10.3). Percentage is -1 when unknown.
type UPS struct {
	OnMains, OnBattery, Charging bool
	Percentage, Minutes          int
}

type Profile struct {
	ID        string `json:"id"`
	Available bool   `json:"available"`
}

// State is the host power. Source is "battery" for a laptop, "ups" for a
// station on a UPS or "mains" without any reserve, in which case Battery is
// nil. Threshold is the emergency shutdown charge of the configuration of
// the computer, zero when none is known.
type State struct {
	Source  string   `json:"source"`
	Battery *Battery `json:"battery"`
	// UPS is a UPS beside the battery of a laptop, which alone decides.
	UPS           *Battery  `json:"ups,omitempty"`
	Threshold     int       `json:"threshold"`
	BatteryError  string    `json:"batteryError"`
	Profiles      []Profile `json:"profiles"`
	ActiveProfile string    `json:"activeProfile"`
	CanSet        bool      `json:"canSet"`
	ProfilesError string    `json:"profilesError"`
	Degraded      bool      `json:"degraded"`
}
