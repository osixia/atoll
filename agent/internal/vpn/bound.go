package vpn

import (
	"context"
	"errors"
	"log"
	"slices"

	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
)

// Bound is what the policy imposes on an environment (ARCHITECTURE.md
// 8.5), beside the choices of the person, which stay as
// she made them: without network at all, kept from the microphone, kept
// from the local network, kept to its private networks only. The choices of the person apply
// within it, and come back as they were when the policy no longer
// imposes it.
type Bound struct {
	NoNetwork, NoCapture, NoLocal, TunnelsOnly bool
	// NoWired and NoWiFi keep it from the network while the computer is
	// connected by cable, or by Wi-Fi.
	NoWired, NoWiFi bool
	// Proposed values differ from the built-in defaults only when true.
	// They never restrict a request or become a personal choice.
	Proposed struct {
		Capture, Local, NoNetwork, TunnelsOnly, NoWired, NoWiFi bool
	}
}

// chosenDefaults records explicit choices that would otherwise look
// identical to untouched switches. Called with s.mu held.
func (s *Service) chosenDefaults(env string) *agentv1.IsletNetworkDefaults {
	if s.state.ChosenDefaults == nil {
		s.state.ChosenDefaults = make(map[string]*agentv1.IsletNetworkDefaults)
	}
	if s.state.ChosenDefaults[env] == nil {
		s.state.ChosenDefaults[env] = &agentv1.IsletNetworkDefaults{}
	}
	return s.state.ChosenDefaults[env]
}

// errImposed refuses a choice the policy does not let the person make.
var errImposed = errors.New("Ce réglage est imposé sur cet ordinateur.")

// bound gives what the policy imposes on env, as refreshBounds last read
// it: a name resolution asks it, which must not read the policy each time.
// Called with s.mu held.
func (s *Service) bound(env string) Bound { return s.boundsRead()[env] }

// boundsRead gives the bounds, read at the first use: never empty for want
// of a read. Called with s.mu held.
func (s *Service) boundsRead() map[string]Bound {
	if s.bounds == nil {
		s.refreshBounds()
	}
	return s.bounds
}

// refreshBounds reads again what the policy imposes on each environment,
// nothing without Bounds. Called with s.mu held.
func (s *Service) refreshBounds() {
	s.bounds = map[string]Bound{}
	if s.Bounds == nil {
		return
	}
	for _, env := range s.environments {
		if env != HostEnvironment {
			s.bounds[env] = s.Bounds(env)
		}
	}
}

// localNetwork, tunnelsOnly and captureAllowed are the choices of the
// person within the policy, which the engines and the interface follow.
// Called with s.mu held.
func (s *Service) localNetwork() []string {
	local := s.withBound(s.state.LocalNetwork, func(b Bound, d *agentv1.IsletNetworkDefaults) bool {
		return b.Proposed.Local && s.choicesReadable && !d.GetLocalDenied()
	})
	return slices.DeleteFunc(local, func(e string) bool { return s.bound(e).NoLocal })
}

func (s *Service) tunnelsOnly() []string {
	only := s.withBound(s.state.TunnelsOnly, func(b Bound, d *agentv1.IsletNetworkDefaults) bool {
		return b.TunnelsOnly || b.Proposed.TunnelsOnly && !d.GetOutsideTunnelsAllowed()
	})
	// The computer with its own private network goes out by it alone
	// (computer.go), whatever was chosen.
	if kept, _ := s.computerKept(); kept && slices.Contains(s.environments, HostEnvironment) && !slices.Contains(only, HostEnvironment) {
		only = append(only, HostEnvironment)
		slices.Sort(only)
	}
	return only
}

// noNetwork are the islets whose network is cut, by the person or by the
// policy. Called with s.mu held.
func (s *Service) noNetwork() []string {
	return s.withBound(s.state.NoNetwork, func(b Bound, d *agentv1.IsletNetworkDefaults) bool {
		return b.NoNetwork || b.Proposed.NoNetwork && !d.GetNetworkAllowed()
	})
}

// cut are the environments whose network the plan closes: the islets cut,
// and the captive portal VM while the policy keeps its page from opening.
// Called with s.mu held.
func (s *Service) cut() []string {
	cut := s.noNetwork()
	if s.portalRefused() {
		cut = append(cut, PortalEnvironment)
	}
	return cut
}

func (s *Service) portalRefused() bool { return s.PortalRefused != nil && s.PortalRefused() }

// noWired and noWifi are the islets kept from the network while the
// computer is connected by cable, or by Wi-Fi: by the person or by the
// policy. Called with s.mu held.
func (s *Service) noWired() []string {
	return s.withBound(s.state.NoWired, func(b Bound, d *agentv1.IsletNetworkDefaults) bool {
		return b.NoWired || b.Proposed.NoWired && !d.GetWiredAllowed()
	})
}

func (s *Service) noWifi() []string {
	return s.withBound(s.state.NoWifi, func(b Bound, d *agentv1.IsletNetworkDefaults) bool {
		return b.NoWiFi || b.Proposed.NoWiFi && !d.GetWifiAllowed()
	})
}

// withBound adds imposed restrictions and proposals not overridden by an
// explicit choice of the built-in default. Never persist the resulting list.
func (s *Service) withBound(chosen []string, include func(Bound, *agentv1.IsletNetworkDefaults) bool) []string {
	out := slices.Clone(chosen)
	for env, b := range s.boundsRead() {
		if include(b, s.state.ChosenDefaults[env]) && !slices.Contains(out, env) {
			out = append(out, env)
		}
	}
	slices.Sort(out)
	return out
}

// CaptureAllowed tells whether the environment env is given the microphone
// now, as the responses say (CaptureAllowed): the relay of its microphone
// runs only then (ARCHITECTURE.md 10.1).
func (s *Service) CaptureAllowed(env string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.CaptureChoice && env != HostEnvironment && slices.Contains(s.captureAllowed(), env)
}

func (s *Service) captureAllowed() []string {
	allowed := s.withBound(s.state.CaptureAllowed, func(b Bound, d *agentv1.IsletNetworkDefaults) bool {
		return b.Proposed.Capture && s.choicesReadable && !d.GetCaptureDenied()
	})
	return slices.DeleteFunc(allowed, func(e string) bool { return s.bound(e).NoCapture })
}

// PolicyChanged reads the policy again and applies it at once: an
// environment it now keeps from the local network, or to its private
// networks, is so before the next refresh; the microphone follows in the
// next response.
func (s *Service) PolicyChanged(ctx context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.refreshBounds()
	// The private networks of the organisation follow it.
	// Not saved, they are applied all the same: what the policy now closes
	// never waits for the space of the person.
	var unsaved error
	if changed, err := s.reconcileGiven(); err != nil {
		log.Printf("network: private networks of the policy: %v", err)
	} else if changed {
		unsaved = s.save()
	}
	// And that of the computer, its configuration (computer.go).
	s.dropComputerUses()
	if err := s.derive(); err != nil {
		log.Printf("network: private networks not derived again: %v", err)
	}
	if s.stopped {
		return unsaved
	}
	s.driver.SetLocal(s.localNetwork())
	s.driver.SetTunnelsOnly(s.tunnelsOnly())
	s.driver.SetCut(s.cut())
	s.driver.SetMedia(s.noWired(), s.noWifi())
	return errors.Join(unsaved, s.driver.Apply(ctx, s.vpns()))
}
