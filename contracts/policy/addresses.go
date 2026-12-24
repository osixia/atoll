package policy

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
	"unicode"
)

// The fixed addresses of this computer (ARCHITECTURE.md 9.5): the MDM alone
// gives them, computer by computer, for one Ethernet card, for any card, or
// for a Wi-Fi network of the organisation. Without one, or beside it, the
// person enters an address on the card or the network itself, unless
// LocalAddresses forbids it.

// Bounds of a fixed address, entered on the spot or given by the MDM.
const (
	MinAddressBits = 8
	MaxAddressBits = 30
	MaxAddressDNS  = 3
	// MaxFixedAddresses: the cards of the network VM, any card, and every
	// Wi-Fi of the organisation.
	MaxFixedAddresses = 8 + 1 + MaxOrgWiFis
)

// FixedAddress is one of them, for exactly one of Card, AnyCard and WiFi.
type FixedAddress struct {
	// Card is the MAC address of an Ethernet card, in lower case with
	// colons; AnyCard, every card without an address of its own here.
	Card    string `json:"card,omitempty"`
	AnyCard bool   `json:"anyCard,omitempty"`
	// WiFi is the name of a Wi-Fi network of the organisation
	// (Policy.WiFiNetworks); it serves for no other network.
	WiFi    string `json:"wifi,omitempty"`
	Address string `json:"address"`
	// Mask is the length of the network, 24 for 255.255.255.0.
	Mask int `json:"mask"`
	// Gateway, empty, is the first address of the network, and DNS, the
	// gateway: as when the person enters an address.
	Gateway string   `json:"gateway,omitempty"`
	DNS     []string `json:"dns,omitempty"`
}

var (
	errAddress        = errors.New("adresse invalide : quatre nombres de 0 à 255, par exemple 192.168.1.20")
	errAddressMask    = fmt.Errorf("masque invalide : un nombre de %d à %d, par exemple 24", MinAddressBits, MaxAddressBits)
	errAddressNetwork = errors.New("adresse réservée au réseau lui-même : choisissez-en une autre")
	errAddressGateway = errors.New("passerelle invalide : une autre adresse du même réseau")
	errAddressDNS     = fmt.Errorf("DNS invalides : des adresses comme 192.168.1.1, différentes, %d au plus", MaxAddressDNS)
	errAddressCard    = errors.New("adresse de prise invalide : par exemple 00:00:5e:00:53:10, en minuscules")
	errAddressTarget  = errors.New("une adresse vaut pour une prise, pour toutes ou pour un Wi-Fi")
)

// ErrAddressesOnlyByMDM refuses the fixed addresses in a local document or
// in the folder of an export.
var ErrAddressesOnlyByMDM = errors.New("Seul le MDM de votre organisation peut donner des adresses fixes à un ordinateur.")

func (p Computer) validateFixedAddresses() error {
	if p.FixedAddresses == nil {
		return nil
	}
	list := p.FixedAddresses.Value
	if len(list) > MaxFixedAddresses {
		return fmt.Errorf("trop d’adresses fixes : %d au plus", MaxFixedAddresses)
	}
	seen := map[string]bool{}
	for _, a := range list {
		if err := a.validate(); err != nil {
			return fmt.Errorf("adresse fixe pour %s : %w", a.target(), err)
		}
		if seen[a.target()] {
			return fmt.Errorf("deux adresses fixes pour %s", a.target())
		}
		seen[a.target()] = true
	}
	return nil
}

func (a FixedAddress) target() string {
	switch {
	case a.Card != "":
		return fmt.Sprintf("la prise %q", a.Card)
	case a.WiFi != "":
		return fmt.Sprintf("le Wi-Fi %q", a.WiFi)
	}
	return "toute prise"
}

func (a FixedAddress) validate() error {
	targets := 0
	for _, given := range []bool{a.Card != "", a.AnyCard, a.WiFi != ""} {
		if given {
			targets++
		}
	}
	if targets != 1 {
		return errAddressTarget
	}
	if a.Card != "" && !validCard(a.Card) {
		return errAddressCard
	}
	if a.WiFi != "" && !validSSID(a.WiFi) {
		return errSSID
	}
	if a.Mask < MinAddressBits || a.Mask > MaxAddressBits {
		return errAddressMask
	}
	ip, err := netip.ParseAddr(a.Address)
	if err != nil || ip.String() != a.Address || !OrdinaryIPv4(ip) {
		return errAddress
	}
	return ValidateStatic(a.Static())
}

// Static is the address as a prefix, its gateway, empty for none, and its
// resolvers, those left out completed.
func (a FixedAddress) Static() (address, gateway string, resolvers []string) {
	ip, err := netip.ParseAddr(a.Address)
	if err != nil {
		return a.Address, a.Gateway, a.DNS
	}
	p := netip.PrefixFrom(ip, a.Mask)
	gateway, resolvers = CompleteStatic(p, a.Gateway, a.DNS)
	return p.String(), gateway, resolvers
}

// CompleteStatic gives the fixed address p the gateway left out, the first
// address of its network unless it is p itself, then the resolvers left out,
// the gateway.
func CompleteStatic(p netip.Prefix, gateway string, resolvers []string) (string, []string) {
	if gateway == "" {
		if first := p.Masked().Addr().Next(); first != p.Addr() {
			gateway = first.String()
		}
	}
	if len(resolvers) == 0 && gateway != "" {
		return gateway, []string{gateway}
	}
	return gateway, slices.Clone(resolvers)
}

// ValidateStatic checks a fixed address: an ordinary IPv4 address of its
// network, neither its first nor its last, a gateway of the same network or
// none, a few ordinary resolvers, each written the one usual way.
func ValidateStatic(address, gateway string, resolvers []string) error {
	p, err := netip.ParsePrefix(address)
	if err != nil || !OrdinaryIPv4(p.Addr()) || p.String() != address {
		return errAddress
	}
	if p.Bits() < MinAddressBits || p.Bits() > MaxAddressBits {
		return errAddressMask
	}
	if !HostOf(p, p.Addr()) {
		return errAddressNetwork
	}
	if gateway != "" {
		g, err := netip.ParseAddr(gateway)
		if err != nil || !g.Is4() || g == p.Addr() || !HostOf(p, g) || g.String() != gateway {
			return errAddressGateway
		}
	}
	if len(resolvers) > MaxAddressDNS {
		return errAddressDNS
	}
	for i, r := range resolvers {
		a, err := netip.ParseAddr(r)
		if err != nil || !OrdinaryIPv4(a) || a.String() != r || slices.Contains(resolvers[:i], r) {
			return errAddressDNS
		}
	}
	return nil
}

// OrdinaryIPv4 refuses what is not IPv4 and the addresses no card takes:
// unspecified, loopback, of a link alone, of a group, broadcast or reserved
// (240.0.0.0/4).
func OrdinaryIPv4(a netip.Addr) bool {
	return a.Is4() && !a.IsLoopback() && !a.IsLinkLocalUnicast() && !a.IsMulticast() && a.As4()[0] != 0 && a.As4()[0] < 240
}

// HostOf tells whether a is an address of a device in the IPv4 network p:
// neither the network itself nor its broadcast.
func HostOf(p netip.Prefix, a netip.Addr) bool {
	if !p.Contains(a) {
		return false
	}
	last := p.Masked().Addr().As4()
	for i := p.Bits(); i < 32; i++ {
		last[i/8] |= 0x80 >> (i % 8)
	}
	return a != p.Masked().Addr() && a != netip.AddrFrom4(last)
}

// validCard checks a unicast MAC address in lower case, as the network VM
// names the cards.
func validCard(s string) bool {
	m, err := net.ParseMAC(s)
	return err == nil && len(m) == 6 && m.String() == s && m[0]&1 == 0 && slices.ContainsFunc(m, func(b byte) bool { return b != 0 })
}

var errSSID = errors.New("nom invalide : 32 octets au plus, sans caractère de contrôle")

func validSSID(s string) bool {
	return s != "" && len(s) <= 32 && !strings.ContainsFunc(s, func(r rune) bool { return r == unicode.ReplacementChar || unicode.IsControl(r) })
}

// LocalAddressesAllowed tells whether the person may enter a fixed address
// on this computer.
func (p Computer) LocalAddressesAllowed() bool {
	return p.LocalAddresses == nil || p.LocalAddresses.Value
}

// FixedAddressesLock and LocalAddressesLock name the two settings, by their
// JSON names, for the locks of the MDM.
const (
	FixedAddressesLock = "fixedAddresses"
	LocalAddressesLock = "localAddresses"
)

// OwnChoiceKey tells a setting whose own choice, by the person in her vault,
// goes with a lock for everyone: every one of her policy, and of the
// configuration of the computer the fixed addresses she entered.
func OwnChoiceKey(key string) bool {
	return PolicySettingKey(key) || key == FixedAddressesLock || key == LocalAddressesLock
}
