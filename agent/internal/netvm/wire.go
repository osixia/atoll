// Package netvm runs the network system VM for osixia-atoll-agent (ARCHITECTURE.md
// 11.6.3): the cards of the computer, which NetworkManager drives in the VM,
// and the connections osixia-atoll-agent keeps for it. The VM is not trusted: every
// message is decoded strictly and validated.
package netvm

import (
	"bytes"
	"crypto/sha256"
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
	"github.com/osixia/atoll/contracts/policy"
)

// Port is the name of the virtio-serial port between the VM and osixia-atoll-agent.
const Port = "net.osixia.atoll.netvm"

// MaxFrame bounds the frames between the VM and osixia-atoll-agent: a configuration
// of MaxConnections enterprise connections, each with its private authority
// (policy.MaxAuthority), a status of maxNetworks networks.
const MaxFrame = 512 << 10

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

// MarkSize is the size of the mark given to the VM instead of a secret
// (Connection.secret).
const MarkSize = 16

// ValidateConfig checks a configuration of osixia-atoll-agent, with the secrets
// of its connections.
func ValidateConfig(c *netvmv1.Config) error { return validateConfig(c, false) }

// ValidateGiven checks a configuration as the VM receives it: the secrets
// of its connections replaced by their marks (Connection.secret).
func ValidateGiven(c *netvmv1.Config) error { return validateConfig(c, true) }

func validateConfig(c *netvmv1.Config, given bool) error {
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
		if given && n.Automatic {
			return fmt.Errorf("connection %s: choice of the person given", n.Id)
		}
		if !vpnvm.ValidID(n.Id) || ids[n.Id] {
			return fmt.Errorf("connection identifier %q", n.Id)
		}
		ids[n.Id] = true
		if len(n.Ssid) == 0 || len(n.Ssid) > maxSSID || ssids[string(n.Ssid)] {
			return fmt.Errorf("connection %s: name", n.Id)
		}
		ssids[string(n.Ssid)] = true
		if given && len(n.Wpa3Organization) != 0 || len(n.Wpa3Organization) != 0 && len(n.Wpa3Organization) != sha256.Size {
			return fmt.Errorf("connection %s: WPA3 of the organisation", n.Id)
		}
		if (n.Wpa3 || len(n.Wpa3Organization) != 0) && n.Security != netvmv1.Security_SECURITY_PERSONAL {
			return fmt.Errorf("connection %s: WPA3 of a network without password", n.Id)
		}
		check := secrets
		if given {
			check = marked
		}
		if err := check(n); err != nil {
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
	if err := validateWired(c.Wired, given); err != nil {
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
	if len(n.Secret) != 0 {
		return errors.New("mark of a secret")
	}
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

// marked checks a connection as the VM receives it: no secret, the mark of
// the secret of a personal or enterprise network instead.
func marked(n *netvmv1.Connection) error {
	switch n.Security {
	case netvmv1.Security_SECURITY_OPEN:
		if n.Password != "" || n.Enterprise != nil || len(n.Secret) != 0 {
			return errors.New("secrets on an open network")
		}
		return nil
	case netvmv1.Security_SECURITY_PERSONAL:
		if n.Password != "" || n.Enterprise != nil {
			return errors.New("password given")
		}
	case netvmv1.Security_SECURITY_ENTERPRISE:
		if n.Password != "" || n.Enterprise == nil || n.Enterprise.Password != "" {
			return errors.New("account password given")
		}
		if err := accountFields(n.Enterprise); err != nil {
			return err
		}
		if byCertificate(n.Enterprise) {
			return certificateGiven(n.Enterprise, n.Secret)
		}
	default:
		return errors.New("security")
	}
	if len(n.Secret) != MarkSize {
		return errors.New("mark of the secret")
	}
	return nil
}

// certificateGiven checks what the VM receives of a sign-in by the
// certificate of the computer, e, its fields checked: the certificate, which
// is public, no mark, there being no secret to ask.
func certificateGiven(e *netvmv1.Enterprise, mark []byte) error {
	if len(mark) != 0 {
		return errors.New("mark of a sign-in without secret")
	}
	if _, err := policy.ReadNetworkCertificate(e.Certificate); err != nil {
		return errors.New("certificate of the computer")
	}
	return nil
}

// ValidateSignature checks the answer of osixia-atoll-agent to a SignRequest,
// as the VM received it.
func ValidateSignature(s *netvmv1.Signature) error {
	if s.Refused && len(s.Signature) != 0 || !s.Refused && (len(s.Signature) == 0 || len(s.Signature) > maxSignature) {
		return errors.New("signature")
	}
	return nil
}

// ValidateSecret checks the answer of osixia-atoll-agent to a SecretRequest for
// the connection n, as the VM received it: the secret its security needs,
// under the mark of n, nothing else.
func ValidateSecret(s *netvmv1.Secret, n *netvmv1.Connection) error {
	if s.Refused {
		if len(s.Mark) != 0 || s.Password != "" || s.AccountPassword != "" {
			return errors.New("secret with a refusal")
		}
		return nil
	}
	if !bytes.Equal(s.Mark, n.Secret) || len(s.Mark) != MarkSize {
		return errors.New("mark of the secret")
	}
	full := &netvmv1.Connection{Security: n.Security, Password: s.Password}
	switch n.Security {
	case netvmv1.Security_SECURITY_PERSONAL:
		if s.AccountPassword != "" {
			return errors.New("account password of a personal network")
		}
	case netvmv1.Security_SECURITY_ENTERPRISE:
		if s.Password != "" || n.Enterprise == nil {
			return errors.New("password of an enterprise network")
		}
		full.Password = ""
		full.Enterprise = &netvmv1.Enterprise{Method: n.Enterprise.Method, Identity: n.Enterprise.Identity, Password: s.AccountPassword, Domain: n.Enterprise.Domain}
	default:
		return errors.New("secret of a network without one")
	}
	return secrets(full)
}

// ValidateWiredSecret checks the answer of osixia-atoll-agent to a
// SecretRequest for the card of w, as the VM received it: the password of
// its account, under the mark of w, nothing else.
func ValidateWiredSecret(s *netvmv1.Secret, w *netvmv1.Wired) error {
	if s.Refused {
		if len(s.Mark) != 0 || s.Password != "" || s.AccountPassword != "" {
			return errors.New("secret with a refusal")
		}
		return nil
	}
	if w.Enterprise == nil {
		return errors.New("secret of a card without account")
	}
	if !bytes.Equal(s.Mark, w.Secret) || len(s.Mark) != MarkSize {
		return errors.New("mark of the secret")
	}
	if s.Password != "" {
		return errors.New("password of an enterprise network")
	}
	return account(&netvmv1.Enterprise{Method: w.Enterprise.Method, Identity: w.Enterprise.Identity, Password: s.AccountPassword, Domain: w.Enterprise.Domain})
}

// account checks the sign-in to an enterprise network, Wi-Fi or cable, as
// osixia-atoll-agent keeps it. By the certificate of the computer, neither it
// nor the name it gives is kept there.
func account(e *netvmv1.Enterprise) error {
	if byCertificate(e) {
		if e.Identity != "" || e.Password != "" || len(e.Certificate) != 0 {
			return errors.New("account of a sign-in by certificate")
		}
		return server(e)
	}
	if err := accountFields(e); err != nil {
		return err
	}
	if len(e.Certificate) != 0 {
		return errors.New("certificate of a sign-in by account")
	}
	if e.Password == "" || len(e.Password) > maxAccount || !printable(e.Password) {
		return errors.New("account password")
	}
	return nil
}

// accountFields checks the sign-in to an enterprise network but its password
// and the certificate of the computer.
func accountFields(e *netvmv1.Enterprise) error {
	if e.Method != netvmv1.EnterpriseMethod_ENTERPRISE_METHOD_PEAP && e.Method != netvmv1.EnterpriseMethod_ENTERPRISE_METHOD_TTLS && !byCertificate(e) {
		return errors.New("method")
	}
	if strings.TrimSpace(e.Identity) == "" || len(e.Identity) > maxAccount || !printable(e.Identity) {
		return errors.New("identity")
	}
	return server(e)
}

// server checks what proves the authentication server of e: never without a
// domain.
func server(e *netvmv1.Enterprise) error {
	if len(e.Domain) > 253 || !strings.Contains(e.Domain, ".") || !gate.ValidDomain(e.Domain) {
		return errors.New("domain of the authentication server")
	}
	if len(e.Authority) != 0 {
		if _, err := policy.CheckAuthority(e.Authority); err != nil {
			return errors.New("authority of the authentication server")
		}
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
	case *netvmv1.VmMessage_SecretRequest:
		r := b.SecretRequest
		if r.Id == 0 || (r.Ethernet == "") == (r.Connection == "") || r.Connection != "" && !vpnvm.ValidID(r.Connection) ||
			r.Ethernet != "" && macs([]string{r.Ethernet}) != nil {
			return errors.New("secret request")
		}
	case *netvmv1.VmMessage_SignRequest:
		r := b.SignRequest
		if r.Id == 0 || (r.Ethernet == "") == (r.Connection == "") || r.Connection != "" && !vpnvm.ValidID(r.Connection) ||
			r.Ethernet != "" && macs([]string{r.Ethernet}) != nil || len(r.Digest) != sha256.Size {
			return errors.New("signature request")
		}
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
		if a.Wpa3 && (a.Connection == "" || a.State != netvmv1.ActiveState_ACTIVE_STATE_CONNECTED) {
			return errors.New("WPA3 without a Wi-Fi joined")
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
