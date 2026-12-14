// Package netvm runs the network system VM for osixia-atoll-agent (ARCHITECTURE.md
// 11.6.3): the cards of the computer, which NetworkManager drives in the VM,
// and the connections osixia-atoll-agent keeps for it. The VM is not trusted: every
// message is decoded strictly and validated.
package netvm

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/osixia/atoll/agent/internal/fwvm"
	"github.com/osixia/atoll/agent/internal/gate"
	netvmv1 "github.com/osixia/atoll/agent/internal/netvmproto/v1"
	"github.com/osixia/atoll/agent/internal/publicname"
	"github.com/osixia/atoll/agent/internal/vpnvm"
)

// Port is the name of the virtio-serial port between the VM and osixia-atoll-agent.
const Port = "net.osixia.atoll.netvm"

// MaxFrame bounds the frames between the VM and osixia-atoll-agent: a configuration
// of MaxConnections enterprise connections, a status of maxNetworks
// networks.
const MaxFrame = 256 << 10

// The link of the VM, which it finds by its MAC address, that the host
// joins by tc to the uplink of the firewall VM, where the VM takes the
// address the host had (fwvm.UplinkHost). The VM masks it toward its cards.
const (
	FirewallMAC = "52:54:00:a7:03:01"
	Firewall    = "at-netf"
	LinkBits    = fwvm.LinkBits
)

// FirewallVM is the address of the VM facing the firewall VM.
const FirewallVM = fwvm.UplinkHost

// Bounds of a configuration and of a status.
const (
	MaxConnections = 64
	maxEthernet    = 8
	maxNetworks    = 256
	maxResolvers   = 4
	maxSSID        = 32
	maxAccount     = 256
	maxPortalURL   = 512
	maxKernel      = 64
)

// ValidateConfig checks a configuration of osixia-atoll-agent.
func ValidateConfig(c *netvmv1.Config) error {
	if !publicname.ValidHostname(c.DhcpHostname) {
		return errors.New("DHCP host name")
	}
	if len(c.Connections) > MaxConnections {
		return errors.New("too many connections")
	}
	if len(c.Proposed) > MaxConnections || slices.ContainsFunc(c.Proposed, func(k string) bool { return k == "" || len(k) > 32 }) {
		return errors.New("proposed networks")
	}
	ids, ssids := map[string]bool{}, map[string]bool{}
	for _, n := range c.Connections {
		if !vpnvm.ValidID(n.Id) || ids[n.Id] {
			return fmt.Errorf("connection identifier %q", n.Id)
		}
		ids[n.Id] = true
		if len(n.Ssid) == 0 || len(n.Ssid) > maxSSID || ssids[string(n.Ssid)] {
			return fmt.Errorf("connection %s: name", n.Id)
		}
		ssids[string(n.Ssid)] = true
		if n.Wpa3 && n.Security != netvmv1.Security_SECURITY_PERSONAL {
			return fmt.Errorf("connection %s: WPA3 of a network without password", n.Id)
		}
		if err := secrets(n); err != nil {
			return fmt.Errorf("connection %s: %w", n.Id, err)
		}
		if n.Address != nil {
			if err := validateStatic(n.Address); err != nil {
				return fmt.Errorf("connection %s: %w", n.Id, err)
			}
		}
	}
	if err := macs(c.EthernetDisabled); err != nil {
		return fmt.Errorf("Ethernet cards: %w", err)
	}
	if err := validateWired(c.Wired); err != nil {
		return err
	}
	return ValidatePortal(c.PortalUrl, c.PortalAnswer)
}

// ValidatePortal checks a captive portal test: a plain HTTP address, without
// an account, and its exact answer; or neither, no test.
func ValidatePortal(address, answer string) error {
	if address == "" {
		if answer != "" {
			return errors.New("portal answer without address")
		}
		return nil
	}
	u, err := url.Parse(address)
	if err != nil || len(address) > maxPortalURL || u.Scheme != "http" || u.Host == "" || u.User != nil || !printable(address) {
		return errors.New("portal address")
	}
	if strings.TrimSpace(answer) == "" || len(answer) > maxAccount || !printable(answer) {
		return errors.New("portal answer")
	}
	return nil
}

// secrets checks the secrets of a connection against its security.
func secrets(n *netvmv1.Connection) error {
	switch n.Security {
	case netvmv1.Security_SECURITY_OPEN:
		if n.Password != "" || n.Enterprise != nil {
			return errors.New("secrets on an open network")
		}
	case netvmv1.Security_SECURITY_PERSONAL:
		// WPA: a passphrase of 8 to 63 bytes, or 64 hexadecimal digits.
		// Accents are written in UTF-8, as NetworkManager and the boxes
		// that accept them do; never a control character.
		p := n.Password
		if n.Enterprise != nil || len(p) < 8 || len(p) > 64 || !utf8.ValidString(p) || !printable(p) ||
			len(p) == 64 && strings.ContainsFunc(p, func(r rune) bool { return !strings.ContainsRune("0123456789abcdefABCDEF", r) }) {
			return errors.New("password")
		}
	case netvmv1.Security_SECURITY_ENTERPRISE:
		if n.Password != "" || n.Enterprise == nil {
			return errors.New("account")
		}
		return account(n.Enterprise)
	default:
		return errors.New("security")
	}
	return nil
}

// account checks the sign-in to an enterprise network, Wi-Fi or cable.
func account(e *netvmv1.Enterprise) error {
	switch {
	case e.Method != netvmv1.EnterpriseMethod_ENTERPRISE_METHOD_PEAP && e.Method != netvmv1.EnterpriseMethod_ENTERPRISE_METHOD_TTLS:
		return errors.New("method")
	case strings.TrimSpace(e.Identity) == "" || len(e.Identity) > maxAccount || !printable(e.Identity):
		return errors.New("identity")
	case e.Password == "" || len(e.Password) > maxAccount || !printable(e.Password):
		return errors.New("account password")
	case len(e.Domain) > 253 || !strings.Contains(e.Domain, ".") || !gate.ValidDomain(e.Domain):
		return errors.New("domain of the authentication server")
	}
	return nil
}

// ValidateVM checks a message of the VM.
func ValidateVM(m *netvmv1.VmMessage) error {
	switch b := m.Body.(type) {
	case *netvmv1.VmMessage_Hello:
		if len(b.Hello.Kernel) > maxKernel || !printable(b.Hello.Kernel) {
			return errors.New("kernel")
		}
	case *netvmv1.VmMessage_Status:
		return validateStatus(b.Status)
	case *netvmv1.VmMessage_Result:
	default:
		return errors.New("empty message")
	}
	return nil
}

func validateStatus(s *netvmv1.Status) error {
	if w := s.Wifi; w != nil {
		if len(w.Networks) > maxNetworks {
			return errors.New("too many networks")
		}
		seen := map[string]bool{}
		for _, n := range w.Networks {
			if len(n.Ssid) == 0 || len(n.Ssid) > maxSSID || seen[string(n.Ssid)] || n.Signal > 100 || n.Security == netvmv1.Security_SECURITY_UNSPECIFIED ||
				(n.Wpa3 || n.Weak) && n.Security != netvmv1.Security_SECURITY_PERSONAL {
				return errors.New("network")
			}
			seen[string(n.Ssid)] = true
		}
	}
	if len(s.Ethernet) > maxEthernet {
		return errors.New("too many Ethernet cards")
	}
	cards := make([]string, len(s.Ethernet))
	for i, e := range s.Ethernet {
		cards[i] = e.Mac
	}
	if err := macs(cards); err != nil {
		return fmt.Errorf("Ethernet cards: %w", err)
	}
	if a := s.Active; a != nil {
		if a.State == netvmv1.ActiveState_ACTIVE_STATE_UNSPECIFIED || (a.Connection == "") == (a.Ethernet == "") ||
			a.Connection != "" && !vpnvm.ValidID(a.Connection) || a.Ethernet != "" && macs([]string{a.Ethernet}) != nil {
			return errors.New("active connection")
		}
	}
	if len(s.Refused) > MaxConnections {
		return errors.New("too many refused connections")
	}
	for _, id := range s.Refused {
		if !vpnvm.ValidID(id) {
			return errors.New("refused connection")
		}
	}
	if u := s.Uplink; u != nil {
		if p, err := netip.ParsePrefix(u.Address); err != nil || !p.Addr().Is4() {
			return errors.New("uplink address")
		}
		if a, err := netip.ParseAddr(u.Gateway); u.Gateway != "" && (err != nil || !a.Is4()) {
			return errors.New("uplink gateway")
		}
		if len(u.Resolvers) > maxResolvers || len(u.Ntp) > maxResolvers {
			return errors.New("too many resolvers")
		}
		for _, r := range append(slices.Clone(u.Resolvers), u.Ntp...) {
			if a, err := netip.ParseAddr(r); err != nil || !a.Is4() {
				return errors.New("resolver")
			}
		}
	}
	return nil
}

// macs checks distinct unicast Ethernet addresses, written in lower case.
func macs(list []string) error {
	if len(list) > maxEthernet {
		return errors.New("too many")
	}
	seen := map[string]bool{}
	for _, s := range list {
		m, err := net.ParseMAC(s)
		if err != nil || len(m) != 6 || m.String() != s || m[0]&1 != 0 || seen[s] {
			return fmt.Errorf("%q", s)
		}
		seen[s] = true
	}
	return nil
}

// printable refuses control characters.
func printable(s string) bool {
	return !strings.ContainsFunc(s, unicode.IsControl)
}
