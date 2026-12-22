package desktop

import (
	"errors"
	"slices"
	"strings"

	"github.com/osixia/atoll/contracts/policy"
	"github.com/osixia/atoll/ui/internal/agentclient"
)

// The private network of the computer itself (ARCHITECTURE.md 9, « Réseau
// privé de l’ordinateur »): « Utiliser aussi pour cet ordinateur » on a
// private network of WireGuard, in the administrator mode, takes its server
// and its settings into the configuration of the computer, never the key of
// the person: osixia-atoll-agent makes that of the computer, whose public
// key the page shows, then the administrator gives the address of the
// computer in the tunnel. osixia-atoll-agent accepts the configuration in
// the administrator mode alone and refuses a change of what the MDM locks.

var (
	errComputerVPNUnknown = errors.New("Ce réseau privé n’existe plus sur cet ordinateur.")
	errComputerVPNIKEv2   = errors.New("Un réseau privé IPsec ne sert pas à cet ordinateur : seuls ceux en WireGuard le peuvent.")
	errComputerVPNNone    = errors.New("Cet ordinateur n’utilise aucun réseau privé.")
)

// computerVPNFrom is the private network of the computer on the server of
// the connection or the private network id, its settings taken from it;
// addresses those the computer already has on that server.
func computerVPNFrom(state agentclient.State, id string, addresses []string) (policy.ComputerVPN, error) {
	i := slices.IndexFunc(state.Configs, func(c agentclient.Config) bool { return c.ID == id || c.Place != "" && c.Place == id })
	if i < 0 {
		return policy.ComputerVPN{}, errComputerVPNUnknown
	}
	c := state.Configs[i]
	if c.IKEv2 != nil {
		return policy.ComputerVPN{}, errComputerVPNIKEv2
	}
	v := policy.ComputerVPN{Name: c.Name, Endpoint: c.Endpoint, ServerKey: c.PeerKey, AllowedIPs: slices.Clone(c.AllowedIPs),
		DNS: slices.Clone(c.DNS), DNSDomains: slices.Clone(c.DNSDomains), Keepalive: int(c.Keepalive)}
	// Its destinations and names are those of its private network.
	if p := slices.IndexFunc(state.Places, func(p agentclient.Place) bool { return p.ID == c.Place }); c.Place != "" && p >= 0 {
		place := state.Places[p]
		v.Name, v.AllowedIPs, v.DNS, v.DNSDomains = place.Name, slices.Clone(place.AllowedIPs), slices.Clone(place.DNS), slices.Clone(place.DNSDomains)
	}
	if computer := state.Computer; computer != nil && computer.Endpoint == v.Endpoint && computer.PeerKey == v.ServerKey {
		v.Addresses = slices.Clone(addresses)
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
		var addresses []string
		if c.ComputerVPN != nil {
			addresses = c.ComputerVPN.Value.Addresses
		}
		v, err := computerVPNFrom(state, id, addresses)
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
