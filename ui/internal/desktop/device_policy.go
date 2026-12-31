package desktop

import (
	"errors"
	"maps"

	devicekinds "github.com/osixia/atoll/contracts/devices"
	"github.com/osixia/atoll/contracts/policy"
	"github.com/osixia/atoll/ui/internal/environments"
	"github.com/osixia/atoll/ui/internal/settings"
)

// The rules of the devices (ARCHITECTURE.md 10.4) are changed one at a time,
// for every islet (id "") or for one: the person's, which osixia-atoll-agent
// keeps, or, in the administrator mode, which alone it accepts them in, those
// of the policy.

// shownRules are the rules of the policy for the interface, never null.
func shownRules(r settings.Rules) settings.Rules { return append(settings.Rules{}, r...) }

// devicePlaces are the rules of the policy and of the person for the islet
// id, "" for the computer.
func (a *App) devicePlaces(id string) (given, mine devicekinds.Places) {
	p := a.policy()
	given.All, mine.All = p.DevicesNow(), a.stationRules()
	if id != "" {
		if d := p.IsletOf(a.isletKey(id)).DevicesNow(); d != nil {
			given.Islet = d.Rules
		}
		mine.Islet = a.environmentRules(id)
	}
	return given, mine
}

// changedRules are rules with rule, or without it.
func changedRules(rules settings.Rules, rule settings.Rule, set bool) (settings.Rules, error) {
	if set {
		rules = rules.With(rule)
	} else {
		rules = rules.Without(rule)
	}
	return rules, rules.Validate()
}

// SetDeviceRule sets a rule of the person, or takes it away.
func (p *API) SetDeviceRule(id string, rule settings.Rule, set bool) error {
	now := p.app.stationRules()
	if id != "" {
		now = p.app.environmentRules(id)
	}
	rules, err := changedRules(now, rule, set)
	if err != nil {
		return err
	}
	return p.app.setRules(id, rules)
}

// SetPolicyDeviceRule sets a rule of the policy, or takes it away, in the
// administrator mode.
func (p *API) SetPolicyDeviceRule(id string, rule settings.Rule, set bool) error {
	change := func(s *policy.Setting[devicekinds.Rules]) (*policy.Setting[devicekinds.Rules], error) {
		var now devicekinds.Rules
		if s != nil {
			now = s.Value
		}
		rules, err := changedRules(now, rule, set)
		if err != nil || len(rules) == 0 {
			return nil, err
		}
		return &policy.Setting[devicekinds.Rules]{Value: rules, Imposed: true}, nil
	}
	if id == "" {
		return p.app.editPolicy(func(c *policy.Policy) (err error) {
			c.DeviceRules, err = change(c.DeviceRules)
			return err
		})
	}
	if _, ok := environments.Find(id); !ok {
		return errNoIslet
	}
	return p.app.changeIsletPolicy(id, func(i *policy.Islet) (err error) {
		i.DeviceRules, err = change(i.DeviceRules)
		return err
	})
}

// fixed is v imposed, or nothing.
func fixed[T any](v T, imposed bool) *policy.Setting[T] {
	if !imposed {
		return nil
	}
	return &policy.Setting[T]{Value: v, Imposed: true}
}

// SetIsolation, in the administrator mode, imposes on this computer the
// group (network, devices) apart on its VMs, isolated, or on the computer,
// the basic protection; or, not imposed, leaves it free. osixia-atoll-agent then
// keeps its functions there.
func (p *API) SetIsolation(group string, imposed, isolated bool) error {
	if _, ok := policy.ProtectionGroups[group]; !ok {
		return errors.New("Cette protection n’existe pas.")
	}
	return p.app.editComputer(func(c *policy.Computer) error {
		now := map[string]bool{}
		if c.Isolation != nil {
			maps.Copy(now, c.Isolation.Value)
		}
		delete(now, group)
		if imposed {
			now[group] = isolated
		}
		c.Isolation = nil
		if len(now) > 0 {
			c.Isolation = &policy.Setting[map[string]bool]{Value: now, Imposed: true}
		}
		return nil
	})
}
