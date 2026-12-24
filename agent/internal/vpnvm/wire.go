// Package vpnvm runs the VPN system VM for osixia-atoll-agent (ARCHITECTURE.md
// 11.6.3): the tunnels of the environments, which the VM encrypts and
// decrypts, the host still filtering their traffic. The VM is not trusted:
// every message is decoded strictly and validated.
package vpnvm

import (
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	vpnvmv1 "github.com/osixia/atoll/agent/internal/vpnvmproto/v1"
	"github.com/osixia/atoll/contracts/ikealgo"
)

// Port is the name of the virtio-serial port between the VM and osixia-atoll-agent.
const Port = "net.osixia.atoll.vpnvm"

// MaxFrame bounds the frames between the VM and osixia-atoll-agent.
const MaxFrame = 64 << 10

// The two links of the VM to the host, which the VM finds by their MAC
// address: the clear side, where the traffic of the environments to their
// tunnels comes and goes, and the encrypted side, where the VM reaches the
// servers of its tunnels only.
const (
	ClearMAC      = "52:54:00:a7:00:01"
	EncryptedMAC  = "52:54:00:a7:00:02"
	ClearHost     = "10.203.254.1"
	ClearVM       = "10.203.254.2"
	EncryptedHost = "10.203.255.1"
	EncryptedVM   = "10.203.255.2"
	// LinkBits is the prefix length of both links.
	LinkBits = 30
)

// DNSSources are the addresses the DNS of the tunnels is asked from, by the
// firewall VM or the host, one per tunnel (DNSSource), beside ClearHost on
// the clear side: the VM sends the names asked from the address of a tunnel
// into that tunnel alone, even when two tunnels have the same DNS
// (ARCHITECTURE.md 11.6.3).
var DNSSources = netip.MustParsePrefix("10.203.254.16/28")

// DNSSource is the address the DNS of the tunnel of slot, below MaxTunnels,
// is asked from.
func DNSSource(slot int) string {
	a := DNSSources.Addr().As4()
	a[3] += byte(slot)
	return netip.AddrFrom4(a).String()
}

// EncryptedSources are the addresses the tunnels of IKEv2 go out from, one
// per tunnel (EncryptedSource), beside EncryptedVM on the encrypted side,
// WireGuard keeping that one: the kernel of the VM finds the VTI interface of
// an incoming packet by the address of its server and its own, so several
// tunnels reach the same server (ARCHITECTURE.md 11.6.3).
var EncryptedSources = netip.MustParsePrefix("10.203.255.16/28")

// EncryptedSource is the address the tunnel of IKEv2 of slot, below
// MaxTunnels, goes out from.
func EncryptedSource(slot int) string {
	a := EncryptedSources.Addr().As4()
	a[3] += byte(slot)
	return netip.AddrFrom4(a).String()
}

// EncryptedSlot is the slot of address, false when it is not exactly one
// EncryptedSource gives.
func EncryptedSlot(address string) (int, bool) {
	a, err := netip.ParseAddr(address)
	if err != nil || !EncryptedSources.Contains(a) || a.String() != address {
		return 0, false
	}
	return int(a.As4()[3] - EncryptedSources.Addr().As4()[3]), true
}

// Environments holds the addresses of the environments on the host
// (vpn.Guest), the sources of the clear side: the links of index 0 to 63
// (envlist.MaxIndex), the computer and the portal included.
var Environments = netip.MustParsePrefix("10.203.0.0/18")

// Links holds the addresses of every link of Atoll on this computer: the
// environments, the system VMs, the DNS of the tunnels.
var Links = netip.MustParsePrefix("10.203.0.0/16")

// Bounds of a configuration.
const (
	MaxTunnels  = 16
	maxPrefixes = 64
	maxSources  = 64 // one per environment (envlist.MaxIndex)
	maxDNS      = 4
)

// Interface is the interface of the tunnel id in the VM.
func Interface(id string) string { return "aw" + id }

// ValidID tells whether id is an identifier of osixia-atoll-agent, 12 hexadecimal
// digits.
func ValidID(id string) bool {
	b, err := hex.DecodeString(id)
	return err == nil && len(b) == 6 && hex.EncodeToString(b) == id
}

// Validate checks a configuration of the tunnels: IPv4 only, the VM having
// no IPv6.
func Validate(c *vpnvmv1.Config) error {
	if len(c.Tunnels) > MaxTunnels {
		return errors.New("too many tunnels")
	}
	ids := map[string]bool{}
	sources := map[string]bool{}
	// One address per tunnel of IKEv2, its own (EncryptedSources).
	locals := map[int]bool{}
	for _, t := range c.Tunnels {
		if !ValidID(t.Id) || ids[t.Id] {
			return fmt.Errorf("tunnel identifier %q", t.Id)
		}
		ids[t.Id] = true
		switch t.Kind {
		case vpnvmv1.TunnelKind_TUNNEL_KIND_UNSPECIFIED:
			if len(t.PrivateKey) != 32 || len(t.PeerKey) != 32 || len(t.PresharedKey) != 0 && len(t.PresharedKey) != 32 || t.Ikev2 != nil {
				return fmt.Errorf("tunnel %s: keys", t.Id)
			}
		case vpnvmv1.TunnelKind_TUNNEL_KIND_IKEV2:
			if err := validIKEv2(t); err != nil {
				return fmt.Errorf("tunnel %s: %w", t.Id, err)
			}
		default:
			return fmt.Errorf("tunnel %s: kind", t.Id)
		}
		endpoint, err := netip.ParseAddrPort(t.Endpoint)
		if err != nil || !endpoint.Addr().Is4() || endpoint.Port() == 0 {
			return fmt.Errorf("tunnel %s: endpoint", t.Id)
		}
		if t.Kind == vpnvmv1.TunnelKind_TUNNEL_KIND_IKEV2 {
			slot, ok := EncryptedSlot(t.LocalAddress)
			if !ok || locals[slot] {
				return fmt.Errorf("tunnel %s: local address %q", t.Id, t.LocalAddress)
			}
			locals[slot] = true
		} else if t.LocalAddress != "" {
			return fmt.Errorf("tunnel %s: a local address without IKEv2", t.Id)
		}
		if t.Keepalive > 65535 {
			return fmt.Errorf("tunnel %s: keepalive", t.Id)
		}
		if err := prefixes(t.Addresses, false); err != nil {
			return fmt.Errorf("tunnel %s: addresses: %w", t.Id, err)
		}
		if err := prefixes(t.AllowedIps, true); err != nil {
			return fmt.Errorf("tunnel %s: destinations: %w", t.Id, err)
		}
		if len(t.Sources) > maxSources || len(t.Dns) > maxDNS {
			return fmt.Errorf("tunnel %s: too many sources", t.Id)
		}
		for _, s := range t.Sources {
			if a, err := netip.ParseAddr(s); err != nil || !Environments.Contains(a) {
				return fmt.Errorf("tunnel %s: source %q", t.Id, s)
			}
		}
		for _, d := range t.Dns {
			if a, err := netip.ParseAddr(d); err != nil || !a.Is4() {
				return fmt.Errorf("tunnel %s: DNS %q", t.Id, d)
			}
		}
		// Its DNS is asked from its own address, never from another tunnel's.
		if len(t.Dns) > 0 || t.DnsSource != "" {
			if a, err := netip.ParseAddr(t.DnsSource); err != nil || !DNSSources.Contains(a) || a.String() != t.DnsSource || sources[t.DnsSource] {
				return fmt.Errorf("tunnel %s: DNS source %q", t.Id, t.DnsSource)
			}
			sources[t.DnsSource] = true
		}
		if t.Probe != "" && !ValidProbe(t.Probe) || !ValidProbeText(t.ProbeText) || t.Probe == "" && (t.ProbeText != "" || t.ProbeSigned) || t.ProbeSigned && t.ProbeText != "" {
			return fmt.Errorf("tunnel %s: probe", t.Id)
		}
	}
	return nil
}

// ValidProbe tells whether s is the address of a probe: http or https, a
// host that is an IPv4 address or a domain name, an optional port, a path
// and a query, nothing else (no user, no fragment), at most 512 bytes.
func ValidProbe(s string) bool {
	if len(s) > 512 || strings.ContainsAny(s, " \t\r\n\\") {
		return false
	}
	u, err := url.Parse(s)
	if err != nil || u.Scheme != "http" && u.Scheme != "https" || u.User != nil || u.Fragment != "" || u.Opaque != "" {
		return false
	}
	if port := u.Port(); port != "" {
		if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 {
			return false
		}
	}
	host := u.Hostname()
	if a, err := netip.ParseAddr(host); err == nil {
		return a.Is4()
	}
	return validDomain(host)
}

// ValidProbeText tells whether s may be the text a probe expects: at most
// 256 bytes of UTF-8, without control characters.
func ValidProbeText(s string) bool {
	return len(s) <= 256 && utf8.ValidString(s) && !strings.ContainsFunc(s, unicode.IsControl)
}

// ValidKernel tells a kernel release the VM may say in its hello, written
// to the journal of osixia-atoll-agent: bounded, valid UTF-8, no control
// character.
func ValidKernel(s string) bool {
	return len(s) <= 64 && utf8.ValidString(s) && !strings.ContainsFunc(s, unicode.IsControl)
}

// validDomain tells whether d is a domain name of letters, digits and
// hyphens, in labels of at most 63 bytes.
func validDomain(d string) bool {
	if d == "" || len(d) > 253 {
		return false
	}
	for label := range strings.SplitSeq(d, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, r := range label {
			if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-') {
				return false
			}
		}
	}
	return true
}

// prefixes checks IPv4 prefixes, masked if masked.
func prefixes(list []string, masked bool) error {
	if len(list) > maxPrefixes {
		return errors.New("too many")
	}
	for _, s := range list {
		p, err := netip.ParsePrefix(s)
		if err != nil || !p.Addr().Is4() || masked && p.Masked() != p {
			return fmt.Errorf("%q", s)
		}
	}
	return nil
}

// ikeID is an identity of IKEv2 as the VM writes it into the configuration
// of strongSwan: a name, an address, an email or a distinguished name,
// without quotes, braces, spaces or new lines, so that nothing given can
// change the configuration around it.
var ikeID = regexp.MustCompile(`^[A-Za-z0-9._@:=,+-]{1,253}$`)

// caPEM is a certificate in PEM, alone.
var caPEM = regexp.MustCompile(`^-----BEGIN CERTIFICATE-----\r?\n[A-Za-z0-9+/=\r\n]+-----END CERTIFICATE-----\r?\n?$`)

// keyPEM is the key of this computer, PKCS #8 in PEM, as osixia-atoll-agent makes it.
var keyPEM = regexp.MustCompile(`^-----BEGIN PRIVATE KEY-----\r?\n[A-Za-z0-9+/=\r\n]+-----END PRIVATE KEY-----\r?\n?$`)

// validIKEv2 checks a tunnel of IKEv2: no key of WireGuard, the server by
// its identity and its authority, the person by her identity and password;
// its address is the one the server gives.
func validIKEv2(t *vpnvmv1.Tunnel) error {
	i := t.Ikev2
	switch {
	case i == nil || len(t.PrivateKey) != 0 || len(t.PeerKey) != 0 || len(t.PresharedKey) != 0:
		return errors.New("IKEv2 settings")
	case !ikeID.MatchString(i.ServerId):
		return errors.New("IKEv2 identities")
	case len(i.Ca) > 16<<10 || !caPEM.Match(i.Ca):
		return errors.New("IKEv2 authority")
	// The account of the person, or the certificate of this computer.
	case len(i.Certificate) == 0 && len(i.PrivateKey) == 0:
		if !ikeID.MatchString(i.Identity) {
			return errors.New("IKEv2 identities")
		}
		if len(i.Password) == 0 || len(i.Password) > 256 {
			return errors.New("IKEv2 password")
		}
	case i.Identity != "" || len(i.Password) != 0 || len(i.Certificate) > 16<<10 || !caPEM.Match(i.Certificate) || len(i.PrivateKey) > 4<<10 || !keyPEM.Match(i.PrivateKey):
		return errors.New("IKEv2 certificate of the computer")
	case len(t.Addresses) != 0:
		return errors.New("IKEv2 addresses are the server's")
	}
	if err := (ikealgo.Algorithms{IKE: i.IkeAlgorithms, ESP: i.EspAlgorithms, Signatures: i.Signatures}).Check(); err != nil {
		return errors.New("IKEv2 algorithms")
	}
	return nil
}
