package desktop

import (
	"context"
	"errors"
	"time"

	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"github.com/osixia/atoll/ui/internal/preferences"
	"github.com/osixia/atoll/ui/internal/settings"
)

// The rules of the person for the devices (ARCHITECTURE.md 10.4) are kept by
// osixia-atoll-agent, which decides with them each attachment to an islet; the
// interface shows them and asks for a change. Without an answer of the
// agent, it shows none, every bus open, and changes nothing.

var errNoAgentRules = errors.New("Le service Osixia Atoll ne répond pas : le réglage n’a pas changé.")

func rulesOf(set *agentv1.DeviceRuleSet) settings.Rules {
	r := settings.Rules{Off: append([]string{}, set.GetOff()...), Allow: []settings.DeviceRef{}, Deny: []settings.DeviceRef{}}
	for _, ref := range set.GetAllow() {
		r.Allow = append(r.Allow, settings.DeviceRef{Bus: ref.Bus, Identity: ref.Identity, Name: ref.Name, Kind: ref.Kind})
	}
	for _, ref := range set.GetDeny() {
		r.Deny = append(r.Deny, settings.DeviceRef{Bus: ref.Bus, Identity: ref.Identity, Name: ref.Name, Kind: ref.Kind})
	}
	return r
}

func ruleSetOf(r settings.Rules) *agentv1.DeviceRuleSet {
	set := &agentv1.DeviceRuleSet{Off: append([]string{}, r.Off...)}
	for _, ref := range r.Allow {
		set.Allow = append(set.Allow, &agentv1.DeviceRef{Bus: ref.Bus, Identity: ref.Identity, Name: ref.Name, Kind: ref.Kind})
	}
	for _, ref := range r.Deny {
		set.Deny = append(set.Deny, &agentv1.DeviceRef{Bus: ref.Bus, Identity: ref.Identity, Name: ref.Name, Kind: ref.Kind})
	}
	return set
}

// agentDeviceRules are the rules osixia-atoll-agent gave, and whether it gave them.
func (a *App) agentDeviceRules() (*agentv1.DeviceRules, bool) {
	if a.Agent == nil {
		return &agentv1.DeviceRules{}, false
	}
	return a.Agent.DeviceRules()
}

// stationRules are the rules for every islet.
func (a *App) stationRules() settings.Rules {
	if rules, ok := a.agentDeviceRules(); ok {
		return rulesOf(rules.Computer)
	}
	return settings.Rules{}
}

// environmentRules are the rules of the islet id.
func (a *App) environmentRules(id string) settings.Rules {
	if rules, ok := a.agentDeviceRules(); ok {
		return rulesOf(rules.Islets[id].GetRules())
	}
	return settings.Rules{}
}

// environmentPeripherals are the buses the islet id receives devices from.
func (a *App) environmentPeripherals(id string) preferences.Peripherals {
	if rules, ok := a.agentDeviceRules(); ok {
		islet := rules.Islets[id]
		return preferences.Peripherals{USB: !islet.GetUsbClosed(), Bluetooth: !islet.GetBluetoothClosed()}
	}
	return preferences.Peripherals{USB: true, Bluetooth: true}
}

// changeDeviceRules asks osixia-atoll-agent to change its rules by change.
func (a *App) changeDeviceRules(change func(*agentv1.DeviceRules)) error {
	rules, ok := a.agentDeviceRules()
	if !ok {
		return errNoAgentRules
	}
	if rules.Islets == nil {
		rules.Islets = map[string]*agentv1.IsletDeviceRules{}
	}
	change(rules)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	return a.Agent.SetDeviceRules(ctx, rules)
}

// islet is the rules of the islet id in rules, created if missing.
func islet(rules *agentv1.DeviceRules, id string) *agentv1.IsletDeviceRules {
	if rules.Islets[id] == nil {
		rules.Islets[id] = &agentv1.IsletDeviceRules{}
	}
	return rules.Islets[id]
}
