package desktop

import (
	"context"
	"errors"
	"log"
	"slices"

	"github.com/osixia/atoll/contracts/agentipc"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"

	"github.com/osixia/atoll/contracts/policy"
	"github.com/osixia/atoll/ui/internal/agentclient"
	"github.com/osixia/atoll/ui/internal/bar"
	"github.com/osixia/atoll/ui/internal/power"
	"github.com/osixia/atoll/ui/internal/station"
)

// followBattery follows the battery as osixia-atoll-agent watches it
// (ARCHITECTURE.md 10.3), which decides: at the warning, the view Énergie
// opens once under the bar of the primary screen; at the threshold of
// shutdown, again, with its countdown; at its end, the islets close and the
// computer turns off. The computer locked, nothing opens: the lock screen
// shows the countdown.
func (a *App) followBattery() {
	if a.Agent == nil {
		return
	}
	g := a.Agent.Battery()
	if a.Power != nil && g.Warning > 0 {
		a.Power.SetThresholds(g.Warning, g.Shutdown)
	}
	if a.Power != nil {
		var ups *power.UPS
		if u := g.UPS; u != nil {
			ups = &power.UPS{OnMains: u.OnMains, OnBattery: u.OnBattery, Charging: u.Charging, Percentage: u.Percentage, Minutes: u.Minutes}
		}
		a.Power.SetUPS(ups)
	}
	a.mu.Lock()
	previous := a.batteryGuard
	a.batteryGuard = g
	locked := a.lockPhase != station.PhaseNone
	a.mu.Unlock()
	switch {
	case g.TurningOff && !previous.TurningOff:
		// osixia-atoll-agent closes the islets and turns the computer off
		// (ARCHITECTURE.md 10.3): the screen of the shutdown says how it
		// goes, over the full window.
		go a.show(ViewFull)
	case locked:
	case g.OffAt > 0 && previous.OffAt == 0:
		go a.askBattery(true)
	case g.Low && !previous.Low:
		go a.askBattery(false)
	}
}

// askBattery opens the view Énergie under the bar of the primary screen;
// over the full interface, the countdown opens its page Énergie, the
// warning nothing: the icon of the bar says it.
func (a *App) askBattery(countdown bool) {
	a.mu.Lock()
	if a.visible && a.view == ViewFull {
		if !countdown || a.panel == "energy" {
			a.mu.Unlock()
			return
		}
		a.panel = "energy"
		a.mu.Unlock()
		a.show(ViewFull)
		return
	}
	output := bar.Primary(a.screens)
	if a.visible && a.view == ViewMini && a.device == DeviceEnergy && a.output == output {
		a.mu.Unlock()
		return
	}
	a.output, a.device, a.panel = output, DeviceEnergy, "energy"
	a.asking, a.askedOn = "", ""
	a.mu.Unlock()
	log.Printf("battery: view Énergie, countdown %t", countdown)
	a.show(ViewMini)
}

// batteryNow is the battery for the page.
func (a *App) batteryNow() agentclient.BatteryGuard {
	a.mu.Lock()
	b := a.batteryGuard
	a.mu.Unlock()
	p := a.policy()
	if p.PowerProfile != nil {
		b.PolicyProfile = p.PowerProfile.Value
	}
	if p.OptimizeOnBattery != nil {
		b.PolicyOptimization = &p.OptimizeOnBattery.Value
	}
	return b
}

// BatteryRules are the thresholds of the computer, for the page
// Administration, and their choices.
type BatteryRules struct {
	policy.BatteryRules
	WarningChoices  []int `json:"warningChoices"`
	ShutdownChoices []int `json:"shutdownChoices"`
}

func (a *App) batteryRules() BatteryRules {
	return BatteryRules{BatteryRules: a.computer().Battery(), WarningChoices: policy.BatteryWarningChoices, ShutdownChoices: policy.BatteryShutdownChoices}
}

var errBatteryRule = errors.New("Cette valeur n’est pas proposée.")

// SetComputerBatteryRule, in the administrator mode, sets a threshold of the
// battery for this computer, for every person; osixia-atoll-agent refuses an
// emergency shutdown that is not under the warning.
func (p *API) SetComputerBatteryRule(rule string, percent int) error {
	return p.app.editComputer(func(c *policy.Computer) error {
		setting, choices := c.BatteryRule(rule)
		if choices == nil || !slices.Contains(choices, percent) {
			return errBatteryRule
		}
		*setting = &policy.Setting[int]{Value: percent, Imposed: true}
		return nil
	})
}

func (p *API) SetPowerProfile(id string) error {
	return p.setEnergy(&agentv1.EnergyChoices{Profile: id})
}

func (p *API) SetOptimizeOnBattery(on bool) error {
	return p.setEnergy(&agentv1.EnergyChoices{OptimizeOnBattery: &on})
}

func (p *API) setEnergy(choice *agentv1.EnergyChoices) error {
	if p.app.Agent == nil {
		return errNoAgent
	}
	ctx, cancel := context.WithTimeout(context.Background(), agentipc.RequestTime)
	defer cancel()
	err := p.app.Agent.SetEnergy(ctx, choice)
	p.app.followBattery()
	p.app.publishAll()
	return err
}
