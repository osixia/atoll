package vpn

import (
	"context"
	"errors"
	"slices"

	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"google.golang.org/protobuf/proto"
)

// SetEnvironment trusts the environment id at the link of index, for the
// next Apply (ARCHITECTURE.md 12.10); an empty id frees the index.
func (l *Linux) SetEnvironment(index int, id string) {
	if index < 0 {
		return
	}
	if index >= len(l.Environments) {
		if id == "" {
			return
		}
		l.Environments = append(l.Environments, make([]string, index+1-len(l.Environments))...)
	}
	l.Environments[index] = id
	// No hole at the end: the list stays as long as its last environment.
	for len(l.Environments) > 0 && l.Environments[len(l.Environments)-1] == "" {
		l.Environments = l.Environments[:len(l.Environments)-1]
	}
}

// AddEnvironment trusts one islet more, at the link of index, closed until
// it uses something: its tap is made and the plan names it, before the
// firewall VM gets its link.
func (s *Service) AddEnvironment(ctx context.Context, id string, index int) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if slices.Contains(s.environments, id) {
		return errors.New("islet already trusted")
	}
	s.environments = append(s.environments, id)
	if s.Links == nil {
		s.Links = map[string]int{}
	}
	s.Links[id] = index
	s.driver.SetEnvironment(index, id)
	// What the policy imposes on it holds from its first plan.
	s.refreshBounds()
	s.driver.SetLocal(s.localNetwork())
	s.driver.SetTunnelsOnly(s.tunnelsOnly())
	s.driver.SetCut(s.cut())
	s.driver.SetMedia(s.noWired(), s.noWifi())
	return s.driver.Apply(ctx, s.vpns())
}

// RemoveEnvironment no longer trusts an islet: what the network keeps for
// it goes first (its uses of the connections, local network, ways, choice
// of microphone), so that an islet given its index later inherits nothing;
// then the plan no longer names it.
func (s *Service) RemoveEnvironment(ctx context.Context, id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.removeEnvironment(ctx, id)
}

// ForgetEnvironment is the idempotent form used when retiring a person.
func (s *Service) ForgetEnvironment(ctx context.Context, id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if id != HostEnvironment && !slices.Contains(s.environments, id) {
		return nil
	}
	return s.removeEnvironment(ctx, id)
}

func (s *Service) removeEnvironment(ctx context.Context, id string) error {
	if !slices.Contains(s.environments, id) || id == HostEnvironment {
		return errors.New("unknown islet")
	}
	before, previous := proto.Clone(s.state).(*agentv1.StoredState), s.effective
	drop := func(list []string) []string {
		return slices.DeleteFunc(list, func(e string) bool { return e == id })
	}
	s.state.LocalNetwork, s.state.TunnelsOnly = drop(s.state.LocalNetwork), drop(s.state.TunnelsOnly)
	s.state.NoWired, s.state.NoWifi, s.state.CaptureAllowed = drop(s.state.NoWired), drop(s.state.NoWifi), drop(s.state.CaptureAllowed)
	s.state.NoNetwork = drop(s.state.NoNetwork)
	delete(s.state.ChosenDefaults, id)
	unuse := func(uses []*agentv1.Use) []*agentv1.Use {
		return slices.DeleteFunc(uses, func(u *agentv1.Use) bool { return u.Environment == id })
	}
	for _, v := range s.state.Vpns {
		v.Uses = unuse(v.Uses)
	}
	for _, p := range s.state.Places {
		p.Uses = unuse(p.Uses)
	}
	if err := s.derive(); err != nil {
		s.state, s.effective = before, previous
		return err
	}
	if err := s.save(); err != nil {
		s.state, s.effective = before, previous
		return errors.New("Ce que le réseau garde pour l’îlot n’a pas pu être effacé.")
	}
	s.environments = drop(s.environments)
	if index, ok := s.Links[id]; ok {
		s.driver.SetEnvironment(index, "")
		delete(s.Links, id)
	}
	s.refreshBounds()
	s.driver.SetLocal(s.localNetwork())
	s.driver.SetTunnelsOnly(s.tunnelsOnly())
	s.driver.SetCut(s.cut())
	s.driver.SetMedia(s.noWired(), s.noWifi())
	return s.driver.Apply(ctx, s.vpns())
}

// Reapply gives the driver the plan again, as after a link plugged into the
// firewall VM, which serves it at the first plan naming it once plugged.
func (s *Service) Reapply(ctx context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.driver.Apply(ctx, s.vpns())
}
