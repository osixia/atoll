package vpn

import (
	"errors"
	"log"
	"slices"

	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"google.golang.org/protobuf/proto"
)

// The private network of the computer itself (ARCHITECTURE.md 9, « Réseau
// privé de l’ordinateur »): given by the configuration of the computer,
// never by a person, it holds from the start, before any vault opens. Its
// connection is its own, distinct from those of the persons even towards
// the same server, with the key of this computer, which osixia-atoll-agent
// seals in its TPM and gives the VPN VM alone. While the configuration
// gives it, the computer goes out by it alone, kept within its tunnels, its
// exceptions aside (Plan); its uses in the space of a person are without
// effect.

// ComputerVPNID is the effective connection of the computer, in the
// responses too, an identifier as the VPN VM takes them that no connection
// of a person has (validID, newID).
const ComputerVPNID = "000000000000"

// ComputerNet is the private network of the computer, as its configuration
// gives it, and its key.
type ComputerNet struct {
	Name, Endpoint, ServerKey   string
	AllowedIPs, DNS, DNSDomains []string
	Keepalive                   uint32
	// Addresses are those of this computer in the tunnel; PrivateKey its
	// key, in base64. Either empty, the connection waits, outside the
	// tunnels, and the computer has its exceptions only.
	Addresses  []string
	PrivateKey string
	// SetBy says who gave it: « par votre organisation » or « par
	// l’administrateur » (policy.SetBy).
	SetBy string
}

// computerNet is the private network of the computer now, nil without one.
// Called with s.mu held.
func (s *Service) computerNet() *ComputerNet {
	if s.Computer == nil {
		return nil
	}
	return s.Computer()
}

// computerVPN is the effective connection of the private network c of the
// computer, keeping the state of the link of previous; nil while it waits
// for its key or its address, or when it does not check.
func computerVPN(c *ComputerNet, previous []*agentv1.Vpn, running func(env string) bool) *agentv1.Vpn {
	if c == nil || c.PrivateKey == "" || len(c.Addresses) == 0 {
		return nil
	}
	e := &agentv1.Vpn{Id: ComputerVPNID, Name: c.Name, Addresses: slices.Clone(c.Addresses), PrivateKey: c.PrivateKey,
		PeerKey: c.ServerKey, Endpoint: c.Endpoint, AllowedIps: slices.Clone(c.AllowedIPs), Dns: slices.Clone(c.DNS),
		DnsDomains: slices.Clone(c.DNSDomains), Keepalive: c.Keepalive,
		Uses: []*agentv1.Use{{Environment: HostEnvironment, Required: true}}, Link: "off"}
	if err := prepareKeys(e); err != nil {
		log.Printf("network: private network of the computer: %v", err)
		return nil
	}
	for _, old := range previous {
		if old.Id == ComputerVPNID {
			e.Link, e.Failure, e.Probe = old.Link, old.Failure, old.Probe
		}
	}
	e.Enabled = Wanted(e)
	e.Idle = !running(HostEnvironment)
	if err := Validate(e); err != nil {
		log.Printf("network: private network of the computer: %v", err)
		return nil
	}
	return e
}

// withComputer makes effective carry the private network of the computer,
// when its configuration gives one: its own connection, the uses of the
// computer in the space of a person left without effect. Called with s.mu
// held.
func (s *Service) withComputer(effective []*agentv1.Vpn) []*agentv1.Vpn {
	c := s.computerNet()
	if c == nil {
		return effective
	}
	for _, e := range effective {
		e.Uses = slices.DeleteFunc(e.Uses, hostUse)
		e.Enabled = Wanted(e)
		e.Idle = !slices.ContainsFunc(e.Uses, func(u *agentv1.Use) bool { return (u.Required || u.On) && s.runs(u.Environment) })
	}
	if e := computerVPN(c, s.effective, s.runs); e != nil {
		effective = append(effective, e)
	}
	return effective
}

// computerKept tells that the computer is kept within its private network
// by its configuration, and who decided it. Called with s.mu held.
func (s *Service) computerKept() (bool, string) {
	c := s.computerNet()
	if c == nil {
		return false, ""
	}
	return true, c.SetBy
}

// errComputerKept refuses to give the computer direct Internet back while
// its configuration keeps it within its private network.
func errComputerKept(setBy string) error {
	return errors.New("Cet ordinateur ne sort que par son réseau privé, fixé " + setBy + ".")
}

// computerPublic is the connection of the computer as the responses give
// it, its public key and its state, nil without one: while it waits, its
// link is off and its addresses empty.
func (s *Service) computerPublic() *agentv1.Vpn {
	c := s.computerNet()
	if c == nil {
		return nil
	}
	public := &agentv1.Vpn{Id: ComputerVPNID, Name: c.Name, Addresses: slices.Clone(c.Addresses), PeerKey: c.ServerKey,
		Endpoint: c.Endpoint, AllowedIps: slices.Clone(c.AllowedIPs), Dns: slices.Clone(c.DNS), DnsDomains: slices.Clone(c.DNSDomains),
		Keepalive: c.Keepalive, Uses: []*agentv1.Use{{Environment: HostEnvironment, Required: true}}, Link: "off"}
	if c.PrivateKey != "" {
		keyed := &agentv1.Vpn{PrivateKey: c.PrivateKey}
		if err := prepareKeys(keyed); err == nil {
			public.PublicKey = keyed.PublicKey
		}
	}
	if e := s.find(ComputerVPNID); e != nil {
		public.Link, public.Failure, public.Enabled, public.Idle = e.Link, e.Failure, e.Enabled, e.Idle
	}
	return proto.Clone(public).(*agentv1.Vpn)
}

// TakeComputer derives the connections again from the private network of
// the computer, as its configuration gives it now, without applying them:
// at the start, before Run applies everything.
func (s *Service) TakeComputer() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.derive()
}
