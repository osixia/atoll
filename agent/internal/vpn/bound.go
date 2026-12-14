package vpn

import (
	"context"
	"errors"
	"log"
	"slices"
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
	return slices.DeleteFunc(slices.Clone(s.state.LocalNetwork), func(e string) bool { return s.bound(e).NoLocal })
}

func (s *Service) tunnelsOnly() []string {
	only := slices.Clone(s.state.TunnelsOnly)
	for env, b := range s.boundsRead() {
		if b.TunnelsOnly && !slices.Contains(only, env) {
			only = append(only, env)
		}
	}
	slices.Sort(only)
	return only
}

// noNetwork are the islets whose network is cut, by the person or by the
// policy. Called with s.mu held.
func (s *Service) noNetwork() []string {
	cut := slices.Clone(s.state.NoNetwork)
	for env, b := range s.boundsRead() {
		if b.NoNetwork && !slices.Contains(cut, env) {
			cut = append(cut, env)
		}
	}
	slices.Sort(cut)
	return cut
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
	return s.withBound(s.state.NoWired, func(b Bound) bool { return b.NoWired })
}

func (s *Service) noWifi() []string {
	return s.withBound(s.state.NoWifi, func(b Bound) bool { return b.NoWiFi })
}

// withBound adds to chosen the islets the policy so bounds, sorted.
func (s *Service) withBound(chosen []string, bound func(Bound) bool) []string {
	out := slices.Clone(chosen)
	for env, b := range s.boundsRead() {
		if bound(b) && !slices.Contains(out, env) {
			out = append(out, env)
		}
	}
	slices.Sort(out)
	return out
}

func (s *Service) captureAllowed() []string {
	return slices.DeleteFunc(slices.Clone(s.state.CaptureAllowed), func(e string) bool { return s.bound(e).NoCapture })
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
	if changed, err := s.reconcileGiven(); err != nil {
		log.Printf("network: private networks of the policy: %v", err)
	} else if changed {
		if err := s.save(); err != nil {
			return err
		}
	}
	if s.stopped {
		return nil
	}
	s.driver.SetLocal(s.localNetwork())
	s.driver.SetTunnelsOnly(s.tunnelsOnly())
	s.driver.SetCut(s.cut())
	s.driver.SetMedia(s.noWired(), s.noWifi())
	return s.driver.Apply(ctx, s.vpns())
}
