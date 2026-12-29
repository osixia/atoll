package agentclient

import (
	"context"

	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
)

func (c *Client) SetEnergy(ctx context.Context, choice *agentv1.EnergyChoices) error {
	return c.call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_SET_ENERGY, Energy: choice})
}

// BatteryGuard is the battery as osixia-atoll-agent watches it (ARCHITECTURE.md
// 10.3): Warning and Shutdown, the thresholds of the computer in percent;
// Low, on battery at the warning or under until plugged in; OffAt, when the
// countdown of the emergency shutdown ends, 0 without; TurningOff, the
// countdown over, the islets to close before osixia-atoll-agent turns the computer
// off itself at ForcedAt. Times in Unix milliseconds.
type BatteryGuard struct {
	// Defaults being edited can differ from the personal choices.
	PolicyProfile      string `json:"policyProfile,omitempty"`
	PolicyOptimization *bool  `json:"policyOptimization,omitempty"`
	UsualProfile       string `json:"usualProfile"`
	OptimizeOnBattery  bool   `json:"optimizeOnBattery"`
	OnLaptopBattery    bool   `json:"onLaptopBattery"`
	ProfileFailed      bool   `json:"profileFailed"`
	Warning            int    `json:"warning"`
	Shutdown           int    `json:"shutdown"`
	Low                bool   `json:"low"`
	OffAt              int64  `json:"offAt"`
	TurningOff         bool   `json:"turningOff"`
	ForcedAt           int64  `json:"forcedAt"`
	// UPS is the UPS the USB VM reads, nil without one: for package power.
	UPS *UPS `json:"-"`
}

// UPS is what a UPS says; neither OnMains nor OnBattery, its supply is
// unknown. Percentage is -1 when unknown, Minutes 0.
type UPS struct {
	OnMains, OnBattery, Charging bool
	Percentage, Minutes          int
}

func upsOf(u *agentv1.UpsState) *UPS {
	if u == nil {
		return nil
	}
	ups := &UPS{OnMains: u.OnMains, OnBattery: u.OnBattery, Charging: u.Charging, Percentage: -1, Minutes: int(u.Minutes)}
	if u.Percentage != nil && *u.Percentage <= 100 {
		ups.Percentage = int(*u.Percentage)
	}
	return ups
}

// Battery is the battery as the last response said; nothing while the agent
// is away.
func (c *Client) Battery() BatteryGuard {
	c.mu.Lock()
	defer c.mu.Unlock()
	b := c.battery
	if b == nil || !c.state.Available {
		return BatteryGuard{}
	}
	return BatteryGuard{UsualProfile: b.UsualProfile, OptimizeOnBattery: b.OptimizeOnBattery, OnLaptopBattery: b.OnLaptopBattery, ProfileFailed: b.ProfileFailed, Warning: int(b.Warning), Shutdown: int(b.Shutdown), Low: b.Low, OffAt: b.OffAt, TurningOff: b.TurningOff, ForcedAt: b.ForcedAt, UPS: upsOf(b.Ups)}
}

// StartOffAt is when the computer turns off for its start screen left
// alone, during the last minute (ARCHITECTURE.md 6.0.1), Unix milliseconds;
// 0 otherwise, and while the agent is away.
func (c *Client) StartOffAt() int64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.state.Available {
		return 0
	}
	return c.startOffAt
}

// DistributionUndeclared tells that, in an added session, the distribution
// of the Linux is not one this version of Atoll declares (ARCHITECTURE.md
// 13.3); false while the agent is away.
func (c *Client) DistributionUndeclared() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.state.Available && c.distributionUndeclared
}
