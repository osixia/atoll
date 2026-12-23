package policy

import (
	"encoding/base64"
	"fmt"
	"maps"
	"net"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/osixia/atoll/contracts/ikealgo"
)

// The private networks of the organisation (ARCHITECTURE.md 9, 12.11):
// given by the policy, by their key, the same on every computer; neither
// changed nor deleted by the person. Nothing secret in them: the policy is
// the same for every computer.
//
//   - WireGuard, by computer: osixia-atoll-agent makes the key of this computer,
//     which never leaves it, and shows its public key for the administrator
//     to give the server, with the address of this computer in the tunnel.
//   - IPsec/IKEv2 by strongSwan in the VPN VM: by person, her account
//     (EAP), which she gives on this computer and osixia-atoll-agent keeps; by
//     computer (its certificate, its key in the TPM), to come: osixia-atoll-agent
//     says it does not run such a network yet.

// OrgVPN types and ways to authenticate.
const (
	VPNWireGuard = "wireguard"
	VPNIKEv2     = "ikev2"
	AuthComputer = "computer"
	AuthPerson   = "person"
)

// MaxOrgVPNs bounds the private networks of the organisation.
const MaxOrgVPNs = 8

// OrgVPN is a private network of the organisation and its connection.
type OrgVPN struct {
	Name string `json:"name"`
	Type string `json:"type"`
	Auth string `json:"auth"`
	// Endpoint is the server, name or address, and its port.
	Endpoint string `json:"endpoint"`
	// ServerKey is the public key of the WireGuard server, in base64.
	ServerKey string `json:"serverKey,omitempty"`
	// ServerID and CA are, for IKEv2, the identity of the server and the
	// certificate of the authority that signs its own, in PEM.
	ServerID string `json:"serverId,omitempty"`
	CA       string `json:"ca,omitempty"`
	// Algorithms are, for IKEv2, those it keeps to, without any other; nil,
	// strongSwan proposes its own.
	Algorithms *ikealgo.Algorithms `json:"algorithms,omitempty"`
	// AllowedIPs are its destinations, DNS and DNSDomains its names.
	AllowedIPs []string `json:"allowedIps"`
	DNS        []string `json:"dns,omitempty"`
	DNSDomains []string `json:"dnsDomains,omitempty"`
	Keepalive  int      `json:"keepalive,omitempty"`
	// ProbeURL and ProbeText, or ProbeSigner, recognise it (ARCHITECTURE.md
	// 9.1); optional.
	ProbeURL    string `json:"probeUrl,omitempty"`
	ProbeText   string `json:"probeText,omitempty"`
	ProbeSigner string `json:"probeSigner,omitempty"`
}

var (
	orgVPNKey = regexp.MustCompile(`^[a-z][a-z0-9-]{0,31}$`)
	pemCert   = regexp.MustCompile(`^-----BEGIN CERTIFICATE-----\n[A-Za-z0-9+/=\n]+-----END CERTIFICATE-----\n?$`)
	ikeID     = regexp.MustCompile(`^[A-Za-z0-9._@:=,+-]{1,253}$`)
)

// ValidIKEv2ID tells an identity of IKEv2, of a server or of a person, that
// the VPN VM accepts (agent/internal/vpnvm, the same characters):
// nothing of it reaches the syntax of the configuration of strongSwan.
func ValidIKEv2ID(id string) bool { return ikeID.MatchString(id) }

func (p Policy) validateOrgVPNs() error {
	if len(p.VPNs) > MaxOrgVPNs {
		return fmt.Errorf("trop de réseaux privés dans la politique : %d au plus", MaxOrgVPNs)
	}
	for _, key := range slices.Sorted(maps.Keys(p.VPNs)) {
		v := p.VPNs[key]
		if !orgVPNKey.MatchString(key) {
			return fmt.Errorf("réseau privé %q inconnu : un nom en minuscules, chiffres et tirets", key)
		}
		if err := v.validate(); err != nil {
			return fmt.Errorf("réseau privé %s : %w", key, err)
		}
	}
	return nil
}

func (v OrgVPN) validate() error {
	if strings.TrimSpace(v.Name) != v.Name || v.Name == "" || !utf8.ValidString(v.Name) || utf8.RuneCountInString(v.Name) > 64 || strings.ContainsAny(v.Name, "\r\n\x00") {
		return fmt.Errorf("nom invalide")
	}
	switch {
	case v.Type == VPNWireGuard && v.Auth == AuthComputer:
		if b, err := base64.StdEncoding.DecodeString(v.ServerKey); err != nil || len(b) != 32 || !slices.ContainsFunc(b, func(c byte) bool { return c != 0 }) {
			return fmt.Errorf("clé du serveur WireGuard invalide")
		}
		if v.Algorithms != nil {
			return fmt.Errorf("les algorithmes ne se choisissent que pour ikev2")
		}
	case v.Type == VPNIKEv2 && (v.Auth == AuthComputer || v.Auth == AuthPerson):
		if !ValidIKEv2ID(v.ServerID) || len(v.CA) > 16<<10 || !pemCert.MatchString(v.CA) {
			return fmt.Errorf("identité du serveur IKEv2 ou autorité invalide")
		}
		// Given empty, they would pass for a limit.
		if v.Algorithms != nil && v.Algorithms.Empty() {
			return fmt.Errorf("algorithmes vides : retirez-les pour garder ceux par défaut")
		}
		if v.Algorithms != nil {
			if err := v.Algorithms.Check(); err != nil {
				return err
			}
		}
	default:
		return fmt.Errorf("type %q ou authentification %q inconnus : wireguard par computer, ikev2 par computer ou person", v.Type, v.Auth)
	}
	host, port, err := net.SplitHostPort(v.Endpoint)
	n, e := strconv.Atoi(port)
	if err != nil || e != nil || n < 1 || n > 65535 || host == "" || len(host) > 253 || strings.ContainsAny(host, " /\t\r\n\x00%") {
		return fmt.Errorf("serveur invalide : son nom et son port, vpn.exemple.fr:51820")
	}
	if len(v.AllowedIPs) == 0 || len(v.AllowedIPs) > 64 || len(v.DNS) > 4 || len(v.DNSDomains) > 16 || v.Keepalive < 0 || v.Keepalive > 65535 {
		return fmt.Errorf("destinations, DNS ou maintien invalides")
	}
	for _, a := range v.AllowedIPs {
		if prefix, err := netip.ParsePrefix(a); err != nil || !prefix.Addr().Is4() {
			return fmt.Errorf("destination %q invalide", a)
		}
	}
	for _, d := range v.DNS {
		if ip, err := netip.ParseAddr(d); err != nil || !ip.Is4() {
			return fmt.Errorf("DNS %q invalide", d)
		}
	}
	return nil
}

// CertificateNotice is when the end of the certificate of this computer in
// a private network of the organisation is told, in days before it, of the
// computer only: soon, as an information; very soon, as a warning; past, as
// an error. Without an MDM the administrator gives a new one; with an MDM,
// it will come by itself.
type CertificateNotice struct {
	Soon     int `json:"soon"`
	VerySoon int `json:"verySoon"`
}

// The notice without one in the policy, and its bound.
const (
	DefaultCertificateSoon     = 30
	DefaultCertificateVerySoon = 7
	maxCertificateNotice       = 365
)

// Validate checks that very soon comes after soon, within a year.
func (c CertificateNotice) Validate() error {
	if c.VerySoon < 0 || c.Soon < c.VerySoon || c.Soon > maxCertificateNotice {
		return fmt.Errorf("échéance des certificats invalide : « verySoon » de 0 à « soon », « soon » jusqu’à %d jours", maxCertificateNotice)
	}
	return nil
}

// CertificateNoticeNow gives the notice that applies.
func (p Policy) CertificateNoticeNow() CertificateNotice {
	if p.CertificateNotice != nil {
		return *p.CertificateNotice
	}
	return CertificateNotice{Soon: DefaultCertificateSoon, VerySoon: DefaultCertificateVerySoon}
}
