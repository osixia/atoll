package vpn

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"log"
	"net/netip"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/osixia/atoll/agent/internal/personaldir"
	"github.com/osixia/atoll/contracts/agentipc"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"github.com/osixia/atoll/contracts/ikealgo"
	"github.com/osixia/atoll/contracts/policy"
	"github.com/osixia/atoll/contracts/privatenet"
	"google.golang.org/protobuf/proto"
)

// The private networks of the organisation (contracts/policy OrgVPN):
// osixia-atoll-agent keeps each one as a private network and its connection, marked
// with the key of the policy (Place.policy, Vpn.policy), which the interface
// neither changes nor deletes. Their settings follow the policy.
//
//   - WireGuard by computer: the key of this computer is made here once and
//     kept; the address of this computer in the tunnel is given in the
//     administrator mode (SetOrgAddress).
//   - IKEv2 by person: no key; the account of the person, given by her
//     (setOrgLogin), kept here and given to the VPN VM alone; the server
//     gives the address.
//
// Until then the connection waits, outside the tunnels. A network the
// policy no longer gives goes, its key or the account with it.

// Given is a private network of the organisation, as the policy gives it.
type Given struct {
	Key, Name           string
	Endpoint, ServerKey string
	AllowedIPs, DNS     []string
	DNSDomains          []string
	Keepalive           uint32
	ProbeURL, ProbeText string
	ProbeSigner         string
	// IKEv2, IPsec/IKEv2 by person instead of WireGuard by computer.
	IKEv2 *GivenIKEv2
}

// GivenIKEv2 is how the server of a network of IKEv2 is recognised, and
// whether this computer authenticates itself, by its certificate, instead
// of the account of the person.
type GivenIKEv2 struct {
	ServerID, CA string
	Computer     bool
	// Algorithms are those it keeps to, nil for those of strongSwan.
	Algorithms *ikealgo.Algorithms
}

// reconcileGiven makes the state hold the networks Given gives now; it
// tells whether it changed. One that cannot be taken up as given, which the
// policy checks by the same rules (contracts/policy), stays as it was. The
// caller holds s.mu.
func (s *Service) reconcileGiven() (bool, error) {
	// The networks of the policy are the person's, in their space: none
	// open, nothing to reconcile, nothing made (a key, an enrolment) that
	// would not be kept.
	if _, closed := s.personal.(personaldir.Closed); closed || s.personal == nil || s.unread {
		return false, nil
	}
	var given []Given
	if s.Given != nil {
		given = s.Given()
	}
	before := proto.Clone(s.state).(*agentv1.StoredState)
	keys := map[string]bool{}
	for _, g := range given {
		keys[g.Key] = true
		former := proto.Clone(s.state).(*agentv1.StoredState)
		if err := s.takeGiven(g); err != nil {
			log.Printf("network: private network %s of the policy: %v", g.Key, err)
			s.state = former
		}
	}
	// Those the policy no longer gives go, with their connection.
	gone := func(key string) bool { return key != "" && !keys[key] }
	s.state.Vpns = slices.DeleteFunc(s.state.Vpns, func(v *agentv1.Vpn) bool { return gone(v.Policy) })
	s.state.Places = slices.DeleteFunc(s.state.Places, func(p *agentv1.Place) bool { return gone(p.Policy) })
	return !proto.Equal(before, s.state), nil
}

// takeGiven makes the state hold g; on an error, the caller puts the state
// back.
func (s *Service) takeGiven(g Given) error {
	p := slices.IndexFunc(s.state.Places, func(p *agentv1.Place) bool { return p.Policy == g.Key })
	var place *agentv1.Place
	if p < 0 {
		if len(s.state.Places) >= MaxVPNs || len(s.state.Vpns) >= MaxVPNs {
			return errors.New("no room left")
		}
		id, err := s.newID()
		if err != nil {
			return err
		}
		place = &agentv1.Place{Id: id, Policy: g.Key}
		s.state.Places = append(s.state.Places, place)
	} else {
		place = s.state.Places[p]
	}
	place.Name, place.AllowedIps, place.Dns, place.DnsDomains = g.Name, slices.Clone(g.AllowedIPs), slices.Clone(g.DNS), slices.Clone(g.DNSDomains)
	place.ProbeUrl, place.ProbeText, place.ProbeSigner, place.ProbeFingerprint, place.OnSite = g.ProbeURL, g.ProbeText, g.ProbeSigner, "", false
	v := leading(s.state, place.Id)
	if v == nil {
		id, err := s.newID()
		if err != nil {
			return err
		}
		v = &agentv1.Vpn{Id: id, Place: place.Id}
		s.state.Vpns = append(s.state.Vpns, v)
	}
	v.Policy, v.Name, v.Endpoint, v.PeerKey, v.Keepalive = g.Key, g.Name, g.Endpoint, g.ServerKey, g.Keepalive
	v.AllowedIps, v.Dns, v.DnsDomains = slices.Clone(g.AllowedIPs), slices.Clone(g.DNS), slices.Clone(g.DNSDomains)
	if err := givenAuth(v, place, g); err != nil {
		return err
	}
	place.PolicyPublicKey, place.PolicyPending = v.PublicKey, pending(v)
	place.PolicyLogin, place.PolicyIdentity = v.Ikev2 != nil && !v.Ikev2.Computer, ""
	if place.PolicyLogin {
		place.PolicyIdentity = v.Ikev2.Identity
	}
	return checkGiven(v, place)
}

// checkGiven checks a network of the policy as take and derive will, its
// enrolment aside.
func checkGiven(v *agentv1.Vpn, place *agentv1.Place) error {
	if err := validatePlace(place); err != nil {
		return err
	}
	if err := validateEndpoint(v.Endpoint); err != nil {
		return err
	}
	if v.Ikev2 != nil {
		return checkStoredIKEv2(v, place)
	}
	if !key(v.PeerKey) || v.Keepalive > privatenet.MaxKeepalive {
		return errors.New("Une clé WireGuard est invalide.")
	}
	return nil
}

// givenAuth gives v how it authenticates, as g says: WireGuard, with the
// key of this computer, made once; IKEv2, without keys nor addresses, the
// account of the person kept while the network stays one of IKEv2. A
// network that changes of protocol forgets what the other one kept.
func givenAuth(v *agentv1.Vpn, place *agentv1.Place, g Given) error {
	if g.IKEv2 != nil {
		before := v.Ikev2
		v.PrivateKey, v.PublicKey, v.PresharedKey, v.Addresses = "", "", "", nil
		v.Ikev2 = &agentv1.Ikev2{ServerId: g.IKEv2.ServerID, Ca: g.IKEv2.CA, Computer: g.IKEv2.Computer, Algorithms: algorithmsOf(g.IKEv2.Algorithms)}
		// Kept while the network keeps its way to authenticate: the account
		// of the person, or the key of this computer, its request and its
		// certificate.
		switch {
		case before != nil && !before.Computer && !g.IKEv2.Computer:
			v.Ikev2.Identity, v.Ikev2.Password = before.Identity, before.Password
		case before != nil && before.Computer && g.IKEv2.Computer && before.PrivateKey != "" && place.PolicyCertificateRequest != "":
			v.Ikev2.PrivateKey, v.Ikev2.Certificate = before.PrivateKey, before.Certificate
		case g.IKEv2.Computer:
			key, request, err := newComputerKey()
			if err != nil {
				return err
			}
			v.Ikev2.PrivateKey = key
			place.PolicyCertificateRequest, place.PolicyCertificateUntil = request, 0
		}
		if !g.IKEv2.Computer {
			place.PolicyCertificateRequest, place.PolicyCertificateUntil = "", 0
		}
		return nil
	}
	place.PolicyCertificateRequest, place.PolicyCertificateUntil = "", 0
	if v.Ikev2 != nil {
		v.Ikev2, v.Addresses = nil, nil
	}
	if v.PrivateKey == "" {
		private, err := ecdh.X25519().GenerateKey(rand.Reader)
		if err != nil {
			return err
		}
		v.PrivateKey = base64.StdEncoding.EncodeToString(private.Bytes())
	}
	return prepareKeys(v)
}

// pending tells a connection of the organisation without its address yet,
// or of IKEv2 without the account of the person or the certificate of this
// computer: its tunnel stays down (resting).
func pending(v *agentv1.Vpn) bool {
	if v.Policy == "" {
		return false
	}
	switch {
	case v.Ikev2 != nil && v.Ikev2.Computer:
		return v.Ikev2.PrivateKey == "" || v.Ikev2.Certificate == ""
	case v.Ikev2 != nil:
		return v.Ikev2.Identity == "" || v.Ikev2.Password == ""
	}
	return len(v.Addresses) == 0
}

// SetOrgAddress gives the connection of the private network of the policy
// key its addresses in the tunnel, as its server knows this computer.
func (s *Service) setOrgAddress(key string, addresses []string) error {
	if len(addresses) == 0 || len(addresses) > 8 {
		return errors.New("Indiquez l’adresse de cet ordinateur dans ce réseau privé.")
	}
	for _, a := range addresses {
		prefix, err := netip.ParsePrefix(a)
		if err != nil || !prefix.Addr().Is4() || prefix.Addr().IsMulticast() || prefix.Addr().IsLoopback() {
			return errors.New("L’adresse de cet ordinateur dans ce réseau privé est invalide, par exemple 10.8.0.12/32.")
		}
	}
	i := slices.IndexFunc(s.state.Vpns, func(v *agentv1.Vpn) bool { return v.Policy == key })
	if key == "" || i < 0 {
		return errors.New("Réseau privé de l’organisation inconnu.")
	}
	if s.state.Vpns[i].Ikev2 != nil {
		return errors.New("Ce réseau privé donne lui-même l’adresse de cet ordinateur.")
	}
	s.state.Vpns[i].Addresses = slices.Clone(addresses)
	if p := placeOf(s.state, s.state.Vpns[i].Place); p != nil {
		p.PolicyPending = false
	}
	return nil
}

// MaxPassword bounds the password of the account of a person, as the VPN VM
// does.
const MaxPassword = 256

// setOrgLogin gives the connection of IKEv2 of the private network of the
// policy key the account of the person; both empty, it forgets it.
func (s *Service) setOrgLogin(key, identity, password string) error {
	i := slices.IndexFunc(s.state.Vpns, func(v *agentv1.Vpn) bool { return v.Policy == key })
	if key == "" || i < 0 {
		return errors.New("Réseau privé de l’organisation inconnu.")
	}
	v := s.state.Vpns[i]
	if v.Ikev2 == nil || v.Ikev2.Computer {
		return errors.New("Ce réseau privé ne demande pas de compte.")
	}
	switch {
	case identity == "" && password == "":
	case !policy.ValidIKEv2ID(identity):
		return agentipc.FieldError(agentv1.ErrorField_ERROR_FIELD_IDENTITY, "Cet identifiant n’est pas accepté : des lettres sans accent, des chiffres et . _ @ - seulement.")
	case password == "" || len(password) > MaxPassword || !utf8.ValidString(password) || strings.ContainsRune(password, 0):
		return agentipc.FieldError(agentv1.ErrorField_ERROR_FIELD_PASSWORD, "Indiquez votre mot de passe, de 256 caractères au plus.")
	}
	v.Ikev2.Identity, v.Ikev2.Password = identity, password
	if p := placeOf(s.state, v.Place); p != nil {
		p.PolicyPending, p.PolicyIdentity = pending(v), identity
	}
	return nil
}

var errOrgVPN = errors.New("Ce réseau privé est celui de l’organisation : il ne se modifie ni ne se supprime sur cet ordinateur.")

// ReconcileGiven takes up the private networks the policy gives at the
// start, before the first plan is applied.
func (s *Service) ReconcileGiven() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	changed, err := s.reconcileGiven()
	if err != nil || !changed {
		return err
	}
	return s.save()
}
