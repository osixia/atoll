package policy

import (
	"errors"
	"maps"
	"slices"
)

// The isolation the configuration of the computer imposes or proposes
// (ARCHITECTURE.md 11.6.5): by group of the functions that read what comes
// from outside, either apart on their system VMs or on the computer itself,
// the basic protection, set in the page Protection by the lock beside the
// switch of each group.

// ProtectionGroups are the groups, and their functions as osixia-atoll-agent names
// them: one switch of the page Protection each.
var ProtectionGroups = map[string][]string{
	"network": {"network"},
	"devices": {"usb", "bluetooth"},
}

// IsolationNow is, by group, the isolation imposed: true apart, false on
// the computer; a group absent is free.
func (p Computer) IsolationNow() map[string]bool {
	if s := p.Isolation; Imposed(s, p.Imposed) {
		return maps.Clone(s.Value)
	}
	return nil
}

// IsolationDefaults is, by group, the isolation the policy only proposes:
// what holds when the person has not chosen; nil when it imposes it or
// gives none.
func (p Computer) IsolationDefaults() map[string]bool {
	if s := p.Isolation; s != nil && !Imposed(s, p.Imposed) {
		return maps.Clone(s.Value)
	}
	return nil
}

// ImposedFunctionsNow gives the functions of the groups whose isolation is
// imposed, those apart and those on the computer, in a stable order.
func (p Computer) ImposedFunctionsNow() (apart, computer []string) {
	now := p.IsolationNow()
	for _, g := range slices.Sorted(maps.Keys(now)) {
		if now[g] {
			apart = append(apart, ProtectionGroups[g]...)
		} else {
			computer = append(computer, ProtectionGroups[g]...)
		}
	}
	return apart, computer
}

func (p Computer) validateProtection() error {
	s := p.Isolation
	if s == nil {
		return nil
	}
	if len(s.Value) == 0 {
		return errors.New("protection de l’ordinateur vide")
	}
	for g := range s.Value {
		if _, ok := ProtectionGroups[g]; !ok {
			return errors.New("protection de l’ordinateur invalide")
		}
	}
	return nil
}
