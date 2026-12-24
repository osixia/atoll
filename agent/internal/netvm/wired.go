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
)

// The settings of an Ethernet card instead of the automatic (ARCHITECTURE.md
// 11.6.3, « adresse fixe et câble d’entreprise »): a fixed address, the
// account of an enterprise network (802.1X), attached to the card by its
// MAC address, as a cable has no name. osixia-atoll-agent alone checks them; the VM
// receives them checked.

// Bounds of a fixed address.
const (
	minBits      = 8
	maxBits      = 30
	maxStaticDNS = 3
)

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
		if w.Address == nil && w.Enterprise == nil {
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

// validateStatic checks a fixed address: an ordinary IPv4 address of its
// network, neither its first nor its last, a gateway of the same network or
// none, a few ordinary resolvers.
func validateStatic(s *netvmv1.Static) error {
	p, err := netip.ParsePrefix(s.Address)
	if err != nil || !p.Addr().Is4() || p.Bits() < minBits || p.Bits() > maxBits || !ordinary(p.Addr()) || p.String() != s.Address {
		return errors.New("address")
	}
	if !host(p, p.Addr()) {
		return errors.New("address of its network")
	}
	if s.Gateway != "" {
		g, err := netip.ParseAddr(s.Gateway)
		if err != nil || !g.Is4() || g == p.Addr() || !host(p, g) || g.String() != s.Gateway {
			return errors.New("gateway")
		}
	}
	if len(s.Resolvers) > maxStaticDNS {
		return errors.New("too many resolvers")
	}
	seen := map[string]bool{}
	for _, r := range s.Resolvers {
		a, err := netip.ParseAddr(r)
		if err != nil || !a.Is4() || !ordinary(a) || a.String() != r || seen[r] {
			return errors.New("resolver")
		}
		seen[r] = true
	}
	return nil
}

// ordinary refuses the addresses no card takes: unspecified, loopback, of a
// link alone, of a group, broadcast or reserved (240.0.0.0/4).
func ordinary(a netip.Addr) bool {
	return a.IsValid() && !a.IsUnspecified() && !a.IsLoopback() && !a.IsLinkLocalUnicast() && !a.IsMulticast() &&
		a.As4()[0] != 0 && a.As4()[0] < 240
}

// host tells whether a is an address of a device in p: neither the network
// itself nor its broadcast.
func host(p netip.Prefix, a netip.Addr) bool {
	if !p.Contains(a) {
		return false
	}
	first := p.Masked().Addr()
	return a != first && a != last(p)
}

// last is the broadcast address of p.
func last(p netip.Prefix) netip.Addr {
	b := p.Masked().Addr().As4()
	for i := p.Bits(); i < 32; i++ {
		b[i/8] |= 0x80 >> (i % 8)
	}
	return netip.AddrFrom4(b)
}

// staticOf reads a fixed address as the person writes it: the gateway, by
// default, the first address of the network, the resolvers, the gateway.
func staticOf(w *agentv1.WiredAddress) (*netvmv1.Static, error) {
	if w == nil {
		return nil, errBadAddress
	}
	a, err := netip.ParseAddr(strings.TrimSpace(w.Address))
	if err != nil || !a.Is4() || !ordinary(a) {
		return nil, errBadAddress
	}
	bits, ok := maskBits(w.Mask)
	if !ok {
		return nil, errBadMask
	}
	p := netip.PrefixFrom(a, bits)
	if !host(p, a) {
		return nil, agentipc.FieldError(agentv1.ErrorField_ERROR_FIELD_ADDRESS, "Cette adresse est celle du réseau lui-même : choisissez-en une autre, par exemple "+p.Masked().Addr().Next().Next().String()+".")
	}
	s := &netvmv1.Static{Address: p.String()}
	if g := strings.TrimSpace(w.Gateway); g != "" {
		gateway, err := netip.ParseAddr(g)
		if err != nil || !gateway.Is4() || gateway == a || !host(p, gateway) {
			return nil, errBadGateway
		}
		s.Gateway = gateway.String()
	} else if first := p.Masked().Addr().Next(); first != a {
		s.Gateway = first.String()
	}
	for _, r := range w.Resolvers {
		if r = strings.TrimSpace(r); r == "" {
			continue
		}
		resolver, err := netip.ParseAddr(r)
		if err != nil || !resolver.Is4() || !ordinary(resolver) {
			return nil, errBadDNS
		}
		if !slices.Contains(s.Resolvers, resolver.String()) {
			s.Resolvers = append(s.Resolvers, resolver.String())
		}
	}
	if len(s.Resolvers) > maxStaticDNS {
		return nil, errBadDNS
	}
	if len(s.Resolvers) == 0 && s.Gateway != "" {
		s.Resolvers = []string{s.Gateway}
	}
	if err := validateStatic(s); err != nil {
		return nil, errBadAddress
	}
	return s, nil
}

// maskBits reads a mask as a length, 24 or /24, or dotted, 255.255.255.0.
func maskBits(mask string) (int, bool) {
	mask = strings.TrimPrefix(strings.TrimSpace(mask), "/")
	if n, err := strconv.Atoi(mask); err == nil && len(mask) <= 2 {
		return n, n >= minBits && n <= maxBits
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
	return n, v == 0 && n >= minBits && n <= maxBits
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
	var login *netvmv1.Enterprise
	cable := m.rules().Cable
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
		switch {
		case address != nil:
			s.Address = address
		case w.Automatic:
			s.Address = nil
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
		if s.Address != nil || s.Enterprise != nil {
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
	if w := own; w != nil {
		r.Address = wiredAddress(w.Address)
		if w.Enterprise != nil {
			r.Identity = w.Enterprise.Identity
			r.Refused = e.Refused
		}
		// The network does not let out by the fixed address: perhaps that of
		// another network.
		r.Unreachable = w.Address != nil && e.Connected && m.medium() == Wired &&
			(m.status.Connectivity == netvmv1.Connectivity_CONNECTIVITY_NONE || m.status.Connectivity == netvmv1.Connectivity_CONNECTIVITY_LIMITED)
	}
	return r
}
