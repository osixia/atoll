package vpn

import (
	"errors"
	"log"
	"slices"

	"google.golang.org/protobuf/proto"

	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"github.com/osixia/atoll/contracts/policy"
)

// A private network created on this computer becomes that of the
// organisation (ACTION_ADOPT_NETWORK, in the administrator mode): what the
// policy gives of it, the same on every computer, is taken from it, and it
// is marked with its key, so that reconcileGiven finds it and keeps what is
// this computer's or this person's: the key and the addresses of WireGuard,
// already known to the server, the account of IKEv2, its uses by the
// islets. The other computers make their own key and enrol.

// Messages of a refusal.
var (
	errAdoptUnknown = errors.New("Réseau privé inconnu.")
	errAdoptOrg     = errors.New("Ce réseau privé est déjà celui de l’organisation.")
	errAdoptRemote  = errors.New("Seul un réseau privé joint à distance s’ajoute à la politique.")
	errAdoptSeveral = errors.New("Ce réseau privé a plusieurs connexions : gardez-en une seule pour l’ajouter à la politique.")
	errAdoptShared  = errors.New("Ce réseau privé utilise une clé partagée, que la politique ne donne pas : il ne s’y ajoute pas.")
)

// Adopt makes the private network place that of the policy: write keeps
// what the policy gives of it and returns its key, then the network is
// marked with it, under the lock, so that no reconciliation sees the one
// without the other. A write refused leaves the network as it was.
func (s *Service) Adopt(place string, write func(policy.OrgVPN) (string, error)) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	p := placeOf(s.state, place)
	if p == nil {
		return errAdoptUnknown
	}
	if p.Policy != "" {
		return errAdoptOrg
	}
	connections := slices.DeleteFunc(slices.Clone(s.state.Vpns), func(v *agentv1.Vpn) bool { return v.Place != place })
	switch {
	case len(connections) == 0:
		return errAdoptRemote
	case len(connections) > 1:
		return errAdoptSeveral
	case connections[0].PresharedKey != "":
		return errAdoptShared
	}
	v := connections[0]
	o := orgVPNOf(p, v)
	key, err := write(o)
	if err != nil {
		return err
	}
	p.Policy, v.Policy = key, key
	return s.save()
}

// orgVPNOf is what the policy gives of the private network p reached by v:
// by computer for WireGuard and for IKEv2 by certificate, by person for
// IKEv2 by account.
func orgVPNOf(p *agentv1.Place, v *agentv1.Vpn) policy.OrgVPN {
	o := policy.OrgVPN{Name: p.Name, Type: policy.VPNWireGuard, Auth: policy.AuthComputer, Endpoint: v.Endpoint, ServerKey: v.PeerKey,
		AllowedIPs: slices.Clone(p.AllowedIps), DNS: slices.Clone(p.Dns), DNSDomains: slices.Clone(p.DnsDomains), Keepalive: int(v.Keepalive),
		ProbeURL: p.ProbeUrl, ProbeText: p.ProbeText, ProbeSigner: p.ProbeSigner}
	if o.Name == "" {
		o.Name = v.Name
	}
	if len(o.AllowedIPs) == 0 {
		o.AllowedIPs = slices.Clone(v.AllowedIps)
	}
	if k := v.Ikev2; k != nil {
		o.Type, o.ServerKey, o.ServerID, o.CA = policy.VPNIKEv2, "", k.ServerId, k.Ca
		o.Algorithms = policyAlgorithms(k.Algorithms)
		if !k.Computer {
			o.Auth = policy.AuthPerson
		}
	}
	return o
}

// Messages of a refusal to give a network back to this computer.
var (
	errReleaseOwn      = errors.New("Ce réseau privé n’est pas dans la politique.")
	errReleaseComputer = errors.New("Ce réseau privé s’inscrit par certificat : il ne peut être que celui de la politique.")
)

// GivenKey is the key in the policy of the private network place, empty when
// it is this computer's own.
func (s *Service) GivenKey(place string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if p := placeOf(s.state, place); p != nil {
		return p.Policy
	}
	return ""
}

// Release gives the private network place of the policy back to this
// computer (ACTION_RELEASE_NETWORK, in the administrator mode), the inverse
// of Adopt: it is no longer marked, then write removes it from the policy,
// under the lock, so that no reconciliation forgets it meanwhile: unmarked
// and saved first, a policy written after could only leave it this
// computer's, never lose it. It keeps its key and its addresses, already
// known to the server, its account and its uses: nothing to enrol again.
// One that signs in by certificate, which only the policy gives, stays. A
// write refused marks it again.
func (s *Service) Release(place string, write func(key string) error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	p := placeOf(s.state, place)
	if p == nil {
		return errAdoptUnknown
	}
	key := p.Policy
	if key == "" {
		return errReleaseOwn
	}
	v := leading(s.state, place)
	if v != nil && v.Ikev2 != nil && v.Ikev2.Computer {
		return errReleaseComputer
	}
	// Theirs, a network set aside would be a conflict of their own.
	if v != nil {
		if why := s.asideOf(v.Id); why != nil {
			return why
		}
	}
	before := proto.Clone(s.state).(*agentv1.StoredState)
	p.Policy, p.PolicyPublicKey, p.PolicyPending, p.PolicyLogin, p.PolicyIdentity = "", "", false, false, ""
	if v != nil {
		v.Policy = ""
	}
	if err := s.save(); err != nil {
		s.state = before
		return err
	}
	if err := write(key); err != nil {
		s.state = before
		if saveErr := s.save(); saveErr != nil {
			log.Printf("network: private network %s marked again: %v", key, saveErr)
		}
		return err
	}
	return nil
}
