package netvm

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"google.golang.org/protobuf/proto"

	netvmv1 "github.com/osixia/atoll/agent/internal/netvmproto/v1"
	"github.com/osixia/atoll/contracts/agentipc"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"github.com/osixia/atoll/contracts/policy"
)

// The settings of an Ethernet card instead of the automatic (ARCHITECTURE.md
// 11.6.3, « adresse fixe et câble d’entreprise »): a fixed address, the
// account of an enterprise network (802.1X), attached to the card by its
// MAC address, as a cable has no name. osixia-atoll-agent alone checks them; the VM
// receives them checked.

// noAddressAfter is how long a plugged card waits for an address from the
// network before the interface offers a fixed one, or an account.
const noAddressAfter = 20 * time.Second

// Messages of a refusal, in the words of the person.
var (
	errBadAddress = agentipc.FieldError(agentv1.ErrorField_ERROR_FIELD_ADDRESS, "Cette adresse n’est pas valable : quatre nombres de 0 à 255 séparés par des points, par exemple 192.168.1.20.")
	errBadMask    = agentipc.FieldError(agentv1.ErrorField_ERROR_FIELD_MASK, "Ce masque n’est pas valable : par exemple /24 ou 255.255.255.0.")
	errBadGateway = agentipc.FieldError(agentv1.ErrorField_ERROR_FIELD_GATEWAY, "La passerelle doit être une autre adresse du même réseau que celle de cet ordinateur.")
	errBadDNS     = agentipc.FieldError(agentv1.ErrorField_ERROR_FIELD_DNS, "Les DNS sont des adresses comme 192.168.1.1, trois au plus.")
	errNoCard     = errors.New("Prise réseau inconnue.")
)

// validateWired checks the settings of the Ethernet cards; given, as the VM
// receives them: the password of an account replaced by its mark
// (Wired.secret).
func validateWired(list []*netvmv1.Wired, given bool) error {
	if len(list) > maxEthernet {
		return errors.New("too many Ethernet settings")
	}
	cards := make([]string, len(list))
	for i, w := range list {
		cards[i] = w.Mac
		if given && w.Automatic {
			return fmt.Errorf("Ethernet %s: choice of the person given", w.Mac)
		}
		if w.Address == nil && w.Enterprise == nil && !w.Automatic {
			return fmt.Errorf("Ethernet %s: empty settings", w.Mac)
		}
		if w.Address != nil {
			if err := validateStatic(w.Address); err != nil {
				return fmt.Errorf("Ethernet %s: %w", w.Mac, err)
			}
		}
		switch {
		case given && w.Enterprise != nil:
			if w.Enterprise.Password != "" || !byCertificate(w.Enterprise) && (len(w.Secret) != MarkSize || len(w.Enterprise.Certificate) != 0) {
				return fmt.Errorf("Ethernet %s: account password given", w.Mac)
			}
			err := accountFields(w.Enterprise)
			if err == nil && byCertificate(w.Enterprise) {
				err = certificateGiven(w.Enterprise, w.Secret)
			}
			if err != nil {
				return fmt.Errorf("Ethernet %s: %w", w.Mac, err)
			}
		case len(w.Secret) != 0:
			return fmt.Errorf("Ethernet %s: mark of a secret", w.Mac)
		case byCertificate(w.Enterprise):
			// Given to the cards whose network asks, never kept with them.
			return fmt.Errorf("Ethernet %s: sign-in by certificate kept", w.Mac)
		case w.Enterprise != nil:
			if err := account(w.Enterprise); err != nil {
				return fmt.Errorf("Ethernet %s: %w", w.Mac, err)
			}
		}
	}
	if err := macs(cards); err != nil {
		return fmt.Errorf("Ethernet settings: %w", err)
	}
	return nil
}

// validateStatic checks a fixed address (policy.ValidateStatic).
func validateStatic(s *netvmv1.Static) error {
	return policy.ValidateStatic(s.Address, s.Gateway, s.Resolvers)
}

// staticOf reads a fixed address as the person writes it: the gateway, by
// default, the first address of the network, the resolvers, the gateway.
func staticOf(w *agentv1.WiredAddress) (*netvmv1.Static, error) {
	if w == nil {
		return nil, errBadAddress
	}
	a, err := netip.ParseAddr(strings.TrimSpace(w.Address))
	if err != nil || !policy.OrdinaryIPv4(a) {
		return nil, errBadAddress
	}
	bits, ok := maskBits(w.Mask)
	if !ok {
		return nil, errBadMask
	}
	p := netip.PrefixFrom(a, bits)
	if !policy.HostOf(p, a) {
		return nil, agentipc.FieldError(agentv1.ErrorField_ERROR_FIELD_ADDRESS, "Cette adresse est celle du réseau lui-même : choisissez-en une autre, par exemple "+p.Masked().Addr().Next().Next().String()+".")
	}
	s := &netvmv1.Static{Address: p.String()}
	if g := strings.TrimSpace(w.Gateway); g != "" {
		gateway, err := netip.ParseAddr(g)
		if err != nil || !gateway.Is4() || gateway == a || !policy.HostOf(p, gateway) {
			return nil, errBadGateway
		}
		s.Gateway = gateway.String()
	}
	for _, r := range w.Resolvers {
		if r = strings.TrimSpace(r); r == "" {
			continue
		}
		resolver, err := netip.ParseAddr(r)
		if err != nil || !policy.OrdinaryIPv4(resolver) {
			return nil, errBadDNS
		}
		if !slices.Contains(s.Resolvers, resolver.String()) {
			s.Resolvers = append(s.Resolvers, resolver.String())
		}
	}
	if len(s.Resolvers) > policy.MaxAddressDNS {
		return nil, errBadDNS
	}
	s.Gateway, s.Resolvers = policy.CompleteStatic(p, s.Gateway, s.Resolvers)
	if err := validateStatic(s); err != nil {
		return nil, errBadAddress
	}
	return s, nil
}

// maskBits reads a mask as a length, 24 or /24, or dotted, 255.255.255.0.
func maskBits(mask string) (int, bool) {
	mask = strings.TrimPrefix(strings.TrimSpace(mask), "/")
	if n, err := strconv.Atoi(mask); err == nil && len(mask) <= 2 {
		return n, n >= policy.MinAddressBits && n <= policy.MaxAddressBits
	}
	a, err := netip.ParseAddr(mask)
	if err != nil || !a.Is4() {
		return 0, false
	}
	b := a.As4()
	v := uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3])
	n := 0
	for v&0x80000000 != 0 {
		n, v = n+1, v<<1
	}
	return n, v == 0 && n >= policy.MinAddressBits && n <= policy.MaxAddressBits
}

// wiredAddress is what the interface shows of a fixed address.
func wiredAddress(s *netvmv1.Static) *agentv1.WiredAddress {
	if s == nil {
		return nil
	}
	p, _ := netip.ParsePrefix(s.Address)
	return &agentv1.WiredAddress{Address: p.Addr().String(), Mask: strconv.Itoa(p.Bits()), Gateway: s.Gateway, Resolvers: slices.Clone(s.Resolvers)}
}

// ConfigureEthernet changes what the Ethernet card mac does instead of the
// automatic: a fixed address, or the automatic again; an account, or none.
// The other setting stays.
func (m *Manager) ConfigureEthernet(mac string, w *agentv1.WiredSettings) error {
	if w == nil || macs([]string{mac}) != nil {
		return errNoCard
	}
	var address *netvmv1.Static
	if w.Address != nil {
		var err error
		if address, err = staticOf(w.Address); err != nil {
			return err
		}
	}
	rules := m.rules()
	if w.Address != nil || w.Automatic {
		if err := rules.addressRefusal(rules.cardAddress(mac)); err != nil {
			return err
		}
	}
	var login *netvmv1.Enterprise
	cable := rules.Cable
	if e := w.Enterprise; e != nil {
		if e.Method > agentv1.EnterpriseMethod_ENTERPRISE_METHOD_TTLS {
			return errBadAccount
		}
		login = &netvmv1.Enterprise{Method: netvmv1.EnterpriseMethod(e.Method), Identity: strings.TrimSpace(e.Identity), Password: e.Password, Domain: strings.TrimSpace(e.Domain)}
		if c := cable; c != nil {
			if login.Domain == "" && !m.rules().cableCertificate() {
				login.Method, login.Domain = c.Method, c.Domain
			}
			// As for Wi-Fi (Join): its authority, for its own server.
			if login.Domain == c.Domain && login.Method == c.Method {
				login.Authority, login.FollowsPolicy = c.Authority, true
			}
			if c.Imposed && !login.FollowsPolicy {
				return errBadAccount
			}
		}
		if account(login) != nil {
			return errBadAccount
		}
		if err := authorityInForce(login, time.Now()); err != nil {
			return err
		}
	}
	m.mu.Lock()
	known := m.status != nil && slices.ContainsFunc(m.status.Ethernet, func(e *netvmv1.Ethernet) bool { return e.Mac == mac })
	_, forbidden := m.relayed(mac)
	m.mu.Unlock()
	if !known {
		return errNoCard
	}
	if forbidden {
		return ErrForbidden
	}
	return m.change(func(c *netvmv1.Config) error {
		i := slices.IndexFunc(c.Wired, func(s *netvmv1.Wired) bool { return s.Mac == mac })
		s := &netvmv1.Wired{Mac: mac}
		if i >= 0 {
			s = proto.Clone(c.Wired[i]).(*netvmv1.Wired)
		}
		if address != nil || w.Automatic {
			// Checked again: the rules may have changed since.
			given := m.rules().cardAddress(mac)
			if err := m.rules().addressRefusal(given); err != nil {
				return err
			}
			s.Address, s.Automatic = address, address == nil && given != nil
		}
		switch {
		case login != nil:
			if m.rules().Cable != cable {
				return errBadAccount
			}
			s.Enterprise = login
		case w.ForgetLogin:
			s.Enterprise = nil
		}
		if i >= 0 {
			c.Wired = slices.Delete(c.Wired, i, i+1)
		}
		if s.Address != nil || s.Enterprise != nil || s.Automatic {
			c.Wired = append(c.Wired, s)
		}
		// Applied again even unchanged: the card tries once more.
		c.Generation++
		return nil
	})
}

// wired is the settings of the card mac, nil for the automatic. The caller
// holds m.mu.
func (m *Manager) wired(mac string) *netvmv1.Wired {
	if m.config == nil {
		return nil
	}
	for _, w := range m.config.Wired {
		if w.Mac == mac {
			return w
		}
	}
	return nil
}

// waitAddress follows the plugged cards still without an address, from the
// state of the VM: since when each waits. The caller holds m.mu.
func (m *Manager) waitAddress(s *netvmv1.Status, now time.Time) {
	waiting := map[string]time.Time{}
	for _, e := range s.Ethernet {
		if !e.Carrier || !e.Enabled || e.Connected {
			continue
		}
		since, ok := m.unaddressed[e.Mac]
		if !ok {
			since = now
		}
		waiting[e.Mac] = since
	}
	m.unaddressed = waiting
}

// ethernetCard is what the interface shows of the card e. The caller holds
// m.mu.
func (m *Manager) ethernetCard(e *netvmv1.Ethernet, now time.Time) *agentv1.EthernetCard {
	relayed, forbidden := m.relayed(e.Mac)
	r := &agentv1.EthernetCard{Mac: e.Mac, Carrier: e.Carrier, Enabled: e.Enabled && !forbidden, Connected: e.Connected && !forbidden,
		Relayed: relayed, Forbidden: forbidden, Usb: e.Usb}
	if forbidden {
		return r
	}
	since, waiting := m.unaddressed[e.Mac]
	r.NoAddress = waiting && now.Sub(since) >= noAddressAfter
	r.AsksLogin = e.Eapol
	own := m.wired(e.Mac)
	if m.asked[e.Mac] && m.rules().cableCertificate() && own.GetEnterprise() == nil {
		// Signed in to by the certificate of the computer: nothing to ask.
		r.Certificate, r.AsksLogin, r.Refused = true, false, e.Refused
	}
	rules := m.rules()
	given := rules.cardAddress(e.Mac)
	address, fromMDM := rules.address(given, own.GetAddress(), own.GetAutomatic())
	r.Address, r.AddressGiven, r.AddressClosed = wiredAddress(address), fromMDM, rules.addressRefusal(given) != nil
	if own.GetEnterprise() != nil {
		r.Identity = own.Enterprise.Identity
		r.Refused = e.Refused
	}
	// The network does not let out by the fixed address: perhaps that of
	// another network.
	r.Unreachable = address != nil && e.Connected && m.medium() == Wired &&
		(m.status.Connectivity == netvmv1.Connectivity_CONNECTIVITY_NONE || m.status.Connectivity == netvmv1.Connectivity_CONNECTIVITY_LIMITED)
	return r
}
