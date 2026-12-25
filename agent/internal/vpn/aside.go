package vpn

import (
	"log"
	"slices"

	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
)

// The private networks of an environment go together (ValidateUses): a
// choice of the person that breaks this is refused. A policy may break it too,
// by what it gives or changes, the same for every computer and without
// knowing what each person did. Their choices then stay as they are,
// saved, and that environment alone has no network (ARCHITECTURE.md 9,
// « Réseaux qui ne vont plus ensemble ») until the policy, or the person,
// makes them go together again: which network it would lose, and what would
// then go out another way, is not for osixia-atoll-agent to choose.

// setAside is why the networks of an environment do not go together, and
// the connections of the policy that broke it.
type setAside struct {
	why error
	of  []string
}

// setAside takes the uses of the environments whose networks do not go
// together because of the policy out of the effective connections, and
// keeps them in s.aside, which closes them (cut, tunnelsOnly). Networks of
// the person alone that do not go together are left to ValidateUses. Called
// with s.mu held.
func (s *Service) setAside() {
	former := s.aside
	s.aside = nil
	for _, env := range s.environments {
		only := slices.Contains(s.state.TunnelsOnly, env)
		a := conflict(ForEnvironment(s.effective, env), env, only)
		if a == nil {
			continue
		}
		if s.aside == nil {
			s.aside = map[string]*setAside{}
		}
		s.aside[env] = a
		if former[env] == nil {
			log.Printf("network: private networks of %s do not go together, closed", env)
		}
	}
	if s.aside == nil {
		return
	}
	for _, e := range s.effective {
		e.Uses = slices.DeleteFunc(e.Uses, func(u *agentv1.Use) bool { return s.aside[u.GetEnvironment()] != nil })
		e.Enabled = Wanted(e)
		e.Idle = !slices.ContainsFunc(e.Uses, func(u *agentv1.Use) bool { return (u.Required || u.On) && s.runs(u.Environment) })
	}
}

// conflict tells which connections of the policy do not go with the others
// of the same environment, nil when none is in cause.
func conflict(vpns []*agentv1.Vpn, env string, only bool) *setAside {
	kept := slices.DeleteFunc(slices.Clone(vpns), func(v *agentv1.Vpn) bool { return ofPolicy(v.Policy) })
	if len(kept) == len(vpns) || together(kept, env, only) != nil {
		return nil
	}
	var a setAside
	for _, v := range vpns {
		if !ofPolicy(v.Policy) {
			continue
		}
		if err := together(append(slices.Clone(kept), v), env, only); err != nil {
			a.of = append(a.of, v.Id)
			if a.why == nil {
				a.why = err
			}
			continue
		}
		kept = append(kept, v)
	}
	if a.why == nil {
		return nil
	}
	return &a
}

// newlyAside refuses a choice that sets an environment aside that was not:
// the person is told why, as for networks of her own. Called with s.mu held.
func (s *Service) newlyAside(before map[string]*setAside) error {
	for _, env := range s.environments {
		if a := s.aside[env]; a != nil && before[env] == nil {
			return a.why
		}
	}
	return nil
}

// asideOf is why the connection id is set aside on an environment, nil when
// it is not: its state then says it, the person having something to change.
// Called with s.mu held.
func (s *Service) asideOf(id string) error {
	for _, env := range s.environments {
		if a := s.aside[env]; a != nil && slices.Contains(a.of, id) {
			return a.why
		}
	}
	return nil
}
