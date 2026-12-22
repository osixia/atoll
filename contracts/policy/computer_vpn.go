package policy

import (
	"fmt"
	"net/netip"
)

// ComputerVPN is the private network of the computer itself
// (ARCHITECTURE.md 9, « Réseau privé de l’ordinateur »), in its
// configuration: set by the organisation or by the administrator, never by
// a person, it holds from the start, before any vault opens, and the
// computer then goes out by it alone, its exceptions aside. A connection of
// WireGuard of its own, distinct from those of the persons even towards the
// same server: osixia-atoll-agent makes its private key on this computer and
// seals it in its TPM; nothing secret here. Addresses is the address of this
// computer in the tunnel, the configuration being of this computer alone;
// without it, the connection waits and the computer has its exceptions
// only.
type ComputerVPN struct {
	Name string `json:"name"`
	// Endpoint is the server, name or address, and its port; ServerKey its
	// public key, in base64.
	Endpoint  string `json:"endpoint"`
	ServerKey string `json:"serverKey"`
	// AllowedIPs are its destinations, 0.0.0.0/0 for the whole Internet;
	// DNS and DNSDomains its names.
	AllowedIPs []string `json:"allowedIps"`
	DNS        []string `json:"dns,omitempty"`
	DNSDomains []string `json:"dnsDomains,omitempty"`
	Keepalive  int      `json:"keepalive,omitempty"`
	Addresses  []string `json:"addresses,omitempty"`
}

// MaxComputerVPNAddresses bounds the addresses of the computer in the
// tunnel, as the address of a network of the organisation.
const MaxComputerVPNAddresses = 8

// orgVPN is v as a network of the organisation by computer, whose checks
// it shares.
func (v ComputerVPN) orgVPN() OrgVPN {
	return OrgVPN{Name: v.Name, Type: VPNWireGuard, Auth: AuthComputer, Endpoint: v.Endpoint, ServerKey: v.ServerKey,
		AllowedIPs: v.AllowedIPs, DNS: v.DNS, DNSDomains: v.DNSDomains, Keepalive: v.Keepalive}
}

// Validate checks the network as a network of the organisation by
// computer, and the addresses of the computer in the tunnel.
func (v ComputerVPN) Validate() error {
	if err := v.orgVPN().validate(); err != nil {
		return fmt.Errorf("réseau privé de l’ordinateur : %w", err)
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
