package desktop

import (
	"context"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/osixia/atoll/contracts/policy"
	"github.com/osixia/atoll/ui/internal/agentclient"
)

// The private network of the computer itself (ARCHITECTURE.md 9, « Réseau
// privé de l’ordinateur »): « Utiliser aussi pour cet ordinateur » on a
// private network, in the administrator mode, takes its server and its
// settings into the configuration of the computer, never the key nor the
// account of the person: osixia-atoll-agent makes the key of the computer.
// Of WireGuard, the page shows its public key, then the administrator gives
// the address of the computer in the tunnel; of IPsec/IKEv2, the page gives
// the request of its certificate, then takes that one from a key
// (EnrolComputerVPN). osixia-atoll-agent accepts the configuration in
// the administrator mode alone and refuses a change of what the MDM locks.

var (
	errComputerVPNUnknown = errors.New("Ce réseau privé n’existe plus sur cet ordinateur.")
	errComputerVPNNone    = errors.New("Cet ordinateur n’utilise aucun réseau privé.")
)

// computerVPNFrom is the private network of the computer on the server of
// the connection or the private network id, its settings taken from it;
// the address or the certificate of the computer kept from had, the one it
// already has, on the same server.
func computerVPNFrom(state agentclient.State, id string, had *policy.ComputerVPN) (policy.ComputerVPN, error) {
	i := slices.IndexFunc(state.Configs, func(c agentclient.Config) bool { return c.ID == id || c.Place != "" && c.Place == id })
	if i < 0 {
		return policy.ComputerVPN{}, errComputerVPNUnknown
	}
	c := state.Configs[i]
	v := policy.ComputerVPN{Name: c.Name, Type: policy.VPNWireGuard, Endpoint: c.Endpoint, ServerKey: c.PeerKey, AllowedIPs: slices.Clone(c.AllowedIPs),
		DNS: slices.Clone(c.DNS), DNSDomains: slices.Clone(c.DNSDomains), Keepalive: int(c.Keepalive)}
	if c.IKEv2 != nil {
		v.Type, v.ServerKey, v.ServerID, v.CA = policy.VPNIKEv2, "", c.IKEv2.ServerID, c.IKEv2.CA
		v.Algorithms = c.IKEv2.Algorithms
	}
	// Its destinations and names are those of its private network.
	if p := slices.IndexFunc(state.Places, func(p agentclient.Place) bool { return p.ID == c.Place }); c.Place != "" && p >= 0 {
		place := state.Places[p]
		v.Name, v.AllowedIPs, v.DNS, v.DNSDomains = place.Name, slices.Clone(place.AllowedIPs), slices.Clone(place.DNS), slices.Clone(place.DNSDomains)
	}
	if had != nil && had.Type == v.Type && had.Endpoint == v.Endpoint && had.ServerKey == v.ServerKey && had.ServerID == v.ServerID {
		v.Addresses, v.Certificate = slices.Clone(had.Addresses), had.Certificate
	}
	return v, nil
}

// UseForComputer, in the administrator mode, gives the computer its own
// private network on the server of the private network or connection id,
// or takes it back.
func (p *API) UseForComputer(id string, on bool) error {
	a := p.app
	if a.Agent == nil {
		return errNoAgent
	}
	defer a.NetworkChanged()
	return a.editComputer(func(c *policy.Computer) error {
		if !on {
			c.ComputerVPN = nil
			return nil
		}
		state, _ := a.Agent.Snapshot()
		v, err := computerVPNFrom(state, id, c.ComputerVPNNow())
		if err != nil {
			return err
		}
		c.ComputerVPN = &policy.Setting[policy.ComputerVPN]{Value: v, Imposed: true}
		return nil
	})
}

// SetComputerVPNAddress, in the administrator mode, gives the address of
// the computer in the tunnel of its private network, as its server knows
// it.
func (p *API) SetComputerVPNAddress(address string) error {
	a := p.app
	if a.Agent == nil {
		return errNoAgent
	}
	defer a.NetworkChanged()
	return a.editComputer(func(c *policy.Computer) error {
		if c.ComputerVPN == nil {
			return errComputerVPNNone
		}
		v := c.ComputerVPN.Value
		v.Addresses = nil
		if address = strings.TrimSpace(address); address != "" {
			v.Addresses = []string{address}
		}
		if err := v.Validate(); err != nil {
			return errors.New("L’adresse de cet ordinateur dans ce réseau privé est invalide, par exemple 10.8.0.12/32.")
		}
		c.ComputerVPN.Value = v
		return nil
	})
}

// SaveComputerVPNRequest writes the request of the certificate of this
// computer for its own private network, public, on the USB key device, for
// its administrator; it gives where, for the person.
func (p *API) SaveComputerVPNRequest(device string) (string, error) {
	return p.SaveOrgVPNRequest(agentclient.ComputerVPNID, device)
}

// EnrolComputerVPN gives the private network of the computer the
// certificate its administrator gave back, chosen on a key: in the
// administrator mode, osixia-atoll-agent reads it, checks it against the key
// of this computer and keeps it beside that key, a network the organisation
// imposes included.
func (p *API) EnrolComputerVPN(certificate *agentclient.USBFile) error {
	return p.EnrolOrgVPN(agentclient.ComputerVPNID, "", certificate)
}

// ChangeComputerVPNKey, in the administrator mode, replaces the key of the
// computer for its own private network, that its organisation imposes
// included: osixia-atoll-agent makes the new one, which the server must be
// given before the computer has Internet again.
func (p *API) ChangeComputerVPNKey() error {
	a := p.app
	if a.Agent == nil {
		return errNoAgent
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	defer a.NetworkChanged()
	return a.Agent.ChangeComputerVPNKey(ctx)
}
