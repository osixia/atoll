package policy

import (
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"net/netip"

	"github.com/osixia/atoll/contracts/ikealgo"
)

// ComputerVPN is the private network of the computer itself
// (ARCHITECTURE.md 9, « Réseau privé de l’ordinateur »), in its
// configuration: set by the organisation or by the administrator, never by
// a person, it holds from the start, before any vault opens, and the
// computer then goes out by it alone, its exceptions aside. A connection of
// its own, distinct from those of the persons even towards the same server,
// of WireGuard or of IPsec/IKEv2 by the certificate of the computer, never
// by an account, whose password would be here: osixia-atoll-agent makes its
// private key on this computer and seals it in its TPM; nothing secret
// here. Addresses, for WireGuard, is the address of this computer in the
// tunnel, and Certificate, for IKEv2, its certificate, the configuration
// being of this computer alone; without it, the connection waits and the
// computer has its exceptions only.
type ComputerVPN struct {
	Name string `json:"name"`
	// Type is VPNWireGuard or VPNIKEv2.
	Type string `json:"type"`
	// Endpoint is the server, name or address, and its port; ServerKey its
	// public key of WireGuard, in base64.
	Endpoint  string `json:"endpoint"`
	ServerKey string `json:"serverKey,omitempty"`
	// ServerID and CA are, for IKEv2, the identity of the server and the
	// certificate of the authority that signs its own, in PEM.
	ServerID string `json:"serverId,omitempty"`
	CA       string `json:"ca,omitempty"`
	// Algorithms are, for IKEv2, those it keeps to, as OrgVPN.
	Algorithms *ikealgo.Algorithms `json:"algorithms,omitempty"`
	// AllowedIPs are its destinations, 0.0.0.0/0 for the whole Internet;
	// DNS and DNSDomains its names.
	AllowedIPs []string `json:"allowedIps"`
	DNS        []string `json:"dns,omitempty"`
	DNSDomains []string `json:"dnsDomains,omitempty"`
	Keepalive  int      `json:"keepalive,omitempty"`
	Addresses  []string `json:"addresses,omitempty"`
	// Certificate is that of the key of this computer, public, in PEM:
	// osixia-atoll-agent checks it against its key and the date. One
	// installed on the spot is kept by osixia-atoll-agent, not here.
	Certificate string `json:"certificate,omitempty"`
}

// MaxComputerVPNAddresses bounds the addresses of the computer in the
// tunnel, as the address of a network of the organisation.
const MaxComputerVPNAddresses = 8

// orgVPN is v as a network of the organisation by computer, whose checks
// it shares.
func (v ComputerVPN) orgVPN() OrgVPN {
	return OrgVPN{Name: v.Name, Type: v.Type, Auth: AuthComputer, Endpoint: v.Endpoint, ServerKey: v.ServerKey, ServerID: v.ServerID, CA: v.CA, Algorithms: v.Algorithms,
		AllowedIPs: v.AllowedIPs, DNS: v.DNS, DNSDomains: v.DNSDomains, Keepalive: v.Keepalive}
}

// oneCertificate tells whether text is one certificate, in PEM, and
// nothing else.
func oneCertificate(text string) bool {
	if len(text) > 16<<10 || !pemCert.MatchString(text) {
		return false
	}
	block, rest := pem.Decode([]byte(text))
	if block == nil || len(rest) != 0 {
		return false
	}
	_, err := x509.ParseCertificate(block.Bytes)
	return err == nil
}

// Validate checks the network as a network of the organisation by
// computer, and the addresses of the computer in the tunnel or its
// certificate, nothing of the other type.
func (v ComputerVPN) Validate() error {
	if err := v.orgVPN().validate(); err != nil {
		return fmt.Errorf("réseau privé de l’ordinateur : %w", err)
	}
	switch {
	case v.Type == VPNWireGuard && (v.ServerID != "" || v.CA != "" || v.Certificate != ""):
		return fmt.Errorf("réseau privé de l’ordinateur : identité, autorité et certificat ne servent qu’à ikev2")
	case v.Type == VPNIKEv2 && (v.ServerKey != "" || len(v.Addresses) != 0):
		return fmt.Errorf("réseau privé de l’ordinateur : clé du serveur et adresses ne servent qu’à wireguard")
	case v.Certificate != "" && !oneCertificate(v.Certificate):
		return fmt.Errorf("réseau privé de l’ordinateur : certificat de cet ordinateur invalide")
	}
	if len(v.Addresses) > MaxComputerVPNAddresses {
		return fmt.Errorf("réseau privé de l’ordinateur : %d adresses au plus", MaxComputerVPNAddresses)
	}
	for _, a := range v.Addresses {
		prefix, err := netip.ParsePrefix(a)
		if err != nil || !prefix.Addr().Is4() || prefix.Addr().IsMulticast() || prefix.Addr().IsLoopback() || prefix.Addr().IsUnspecified() {
			return fmt.Errorf("réseau privé de l’ordinateur : adresse %q invalide, par exemple 10.8.0.12/32", a)
		}
	}
	return nil
}

func (p Computer) validateComputerVPN() error {
	if p.ComputerVPN == nil {
		return nil
	}
	return p.ComputerVPN.Value.Validate()
}

// ComputerVPNNow is the private network of the computer, nil without one.
func (p Computer) ComputerVPNNow() *ComputerVPN {
	if p.ComputerVPN == nil {
		return nil
	}
	v := p.ComputerVPN.Value
	return &v
}
