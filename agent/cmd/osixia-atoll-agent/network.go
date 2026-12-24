package main

import (
	"context"
	"errors"
	"log"
	"maps"
	"slices"

	"github.com/osixia/atoll/agent/internal/netvm"
	netvmv1 "github.com/osixia/atoll/agent/internal/netvmproto/v1"
	"github.com/osixia/atoll/agent/internal/personaldir"
	"github.com/osixia/atoll/contracts/agentipc"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"github.com/osixia/atoll/contracts/policy"
)

// withNetwork carries out what the interface asks of the cards of the
// network system VM, and adds its state to every response; without the VM,
// the host keeps its cards and the interface drives them itself. Every
// response also tells the captive portal test of the policy, which the
// interface follows when the computer keeps its cards.
//
// While the computer keeps its cards, turning the Wi-Fi or a cable on or off
// there, which the interface does itself, is kept here too (netvm.KeepWiFi):
// one memory whoever holds the cards (ARCHITECTURE.md 11.6.4), among the
// settings of the person, in their space (personal; nil before it opens).
func withNetwork(call func(context.Context, *agentv1.Request) *agentv1.Response, networkNow func() *netvm.Manager, rules func() netvm.Rules, personal func() personaldir.Files) func(context.Context, *agentv1.Request) *agentv1.Response {
	return func(ctx context.Context, r *agentv1.Request) *agentv1.Response {
		// The network VM of the moment: it may come and go (ARCHITECTURE.md
		// 11.6.5).
		network := networkNow()
		var err error
		switch r.Action {
		case agentv1.Action_ACTION_WIFI_SET_ENABLED, agentv1.Action_ACTION_WIFI_SCAN, agentv1.Action_ACTION_WIFI_CONNECT,
			agentv1.Action_ACTION_WIFI_DISCONNECT, agentv1.Action_ACTION_WIFI_FORGET, agentv1.Action_ACTION_ETHERNET_SET_ENABLED, agentv1.Action_ACTION_ETHERNET_CONFIGURE, agentv1.Action_ACTION_WIFI_CONFIGURE:
			switch {
			case network == nil && r.Action == agentv1.Action_ACTION_WIFI_SET_ENABLED:
				err = netvm.KeepWiFi(personal(), r.Enabled)
			case network == nil && r.Action == agentv1.Action_ACTION_ETHERNET_SET_ENABLED:
				err = netvm.KeepEthernet(personal(), r.Id, r.Enabled)
			case network == nil:
				err = errors.New("Les cartes réseau ne sont pas isolées sur cet ordinateur.")
			case r.Action == agentv1.Action_ACTION_WIFI_SET_ENABLED:
				err = refused(network.SetWiFi(r.Enabled))
			case r.Action == agentv1.Action_ACTION_WIFI_SCAN:
				err = network.Scan(ctx)
			case r.Action == agentv1.Action_ACTION_WIFI_CONNECT:
				err = network.Join(ctx, r.Wifi)
			case r.Action == agentv1.Action_ACTION_WIFI_DISCONNECT:
				err = network.Disconnect(ctx)
			case r.Action == agentv1.Action_ACTION_WIFI_FORGET:
				if err = network.Forget(r.Id); err != nil && !errors.Is(err, netvm.ErrOrgImposed) {
					err = errors.New("Ce réseau n’est plus enregistré.")
				}
			case r.Action == agentv1.Action_ACTION_ETHERNET_SET_ENABLED:
				err = refused(network.SetEthernet(r.Id, r.Enabled))
			case r.Action == agentv1.Action_ACTION_WIFI_CONFIGURE:
				// Its own words, as for a card.
				err = network.ConfigureWiFi(ctx, r.Wifi.GetSsid(), r.Wired)
			case r.Action == agentv1.Action_ACTION_ETHERNET_CONFIGURE:
				// Its own words: what is wrong in what the person wrote.
				err = network.ConfigureEthernet(r.Id, r.Wired)
			}
			r = &agentv1.Request{ProtocolVersion: r.ProtocolVersion, Action: agentv1.Action_ACTION_SNAPSHOT}
		}
		response := call(ctx, r)
		now := rules()
		response.PortalUrl, response.PortalAnswer = now.PortalURL, now.PortalAnswer
		if network != nil {
			response.NetworkVm, response.Medium = network.Snapshot(), network.Medium()
		}
		if err != nil {
			agentipc.SetError(response, err)
		}
		return response
	}
}

// refused words a configuration the agent did not keep, such as an unknown
// card; what the policy forbids keeps its own words.
func refused(err error) error {
	if errors.Is(err, netvm.ErrForbidden) || errors.Is(err, netvm.ErrNoWiFi) {
		return err
	}
	if err != nil {
		return errors.New("Ce changement n’est pas accepté.")
	}
	return nil
}

// networkRules are the decisions of the policy p for the network VM: the
// Wi-Fi and the cables it keeps off, the kinds of networks it keeps off and its captive portal test; a test the
// VM would refuse is no test, no portal detected, nothing opening.
func networkRules(p policy.Policy) netvm.Rules {
	kinds, radios, portal := p.NetworkKindsNow(), p.RadiosNow(), p.CaptivePortalNow()
	r := netvm.Rules{ForbidOpen: !kinds.OpenWiFi, ForbidWeak: !kinds.WeakWiFi, ForbidRelayed: !kinds.RelayedCards, ForbidWiFi: !radios.WiFi, ForbidCable: !radios.Cable, PortalURL: portal.URL, PortalAnswer: portal.Answer}
	r.OnlyOrg = kinds.OnlyOrgWiFi
	r.OrgWiFis = orgWiFis(p)
	r.OrgBy, r.OnlyOrgBy = policy.SetBy(p.Locked, "wifiNetworks"), policy.SetBy(p.Locked, "networkKinds")
	if c := p.CableAccountNow(); c != nil {
		r.Cable = &netvm.OrgCable{Imposed: c.Imposed, Method: enterpriseMethod(c.Value.Method), Domain: c.Value.Domain, Authority: c.Value.Authority()}
	}
	if err := netvm.ValidatePortal(r.PortalURL, r.PortalAnswer); err != nil {
		log.Printf("captive portal test ignored: %v", err)
		r.PortalURL, r.PortalAnswer = "", ""
	}
	return r
}

// addressRules completes r with the fixed addresses of the configuration of
// the computer c, which the MDM alone gives, and whether the person may
// enter one.
func addressRules(r netvm.Rules, c policy.Computer) netvm.Rules {
	if s := c.FixedAddresses; s != nil {
		for _, a := range s.Value {
			address, gateway, resolvers := a.Static()
			r.Addresses = append(r.Addresses, netvm.OrgAddress{Card: a.Card, AnyCard: a.AnyCard, SSID: a.WiFi,
				Address: address, Gateway: gateway, Resolvers: resolvers, Imposed: s.Imposed})
		}
	}
	r.NoOwnAddress, r.NoOwnAddressBy = !c.LocalAddressesAllowed(), policy.SetBy(c.Locked, policy.LocalAddressesLock)
	return r
}

// orgWiFis are the Wi-Fi networks of the organisation for the network VM,
// in the order of their keys.
func orgWiFis(p policy.Policy) []netvm.OrgWiFi {
	given := p.OrgWiFisNow()
	var list []netvm.OrgWiFi
	for _, key := range slices.Sorted(maps.Keys(given)) {
		s := given[key]
		w := netvm.OrgWiFi{Key: key, SSID: []byte(s.Value.SSID), Hidden: s.Value.Hidden, Password: s.Value.Password, Imposed: s.Imposed}
		switch s.Value.Security {
		case policy.WiFiOpen:
			w.Security = netvmv1.Security_SECURITY_OPEN
		case policy.WiFiPersonal:
			w.Security = netvmv1.Security_SECURITY_PERSONAL
		case policy.WiFiEnterprise:
			w.Security = netvmv1.Security_SECURITY_ENTERPRISE
			e := s.Value.Enterprise
			w.Method, w.Domain, w.Authority = enterpriseMethod(e.Method), e.Domain, e.Authority()
		default:
			continue
		}
		list = append(list, w)
	}
	return list
}

func enterpriseMethod(m string) netvmv1.EnterpriseMethod {
	switch m {
	case policy.MethodTTLS:
		return netvmv1.EnterpriseMethod_ENTERPRISE_METHOD_TTLS
	case policy.MethodTLS:
		return netvmv1.EnterpriseMethod_ENTERPRISE_METHOD_TLS
	}
	return netvmv1.EnterpriseMethod_ENTERPRISE_METHOD_PEAP
}
