package hostsettings

import (
	"context"
	"encoding/hex"
	"errors"
	"time"

	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"github.com/osixia/atoll/ui/internal/settings"
)

// The cards of the network system VM (ARCHITECTURE.md 11.6.3): when the
// agent gives them to the VM, the interface reads their state from the
// agent and asks it for each change, instead of NetworkManager of the host,
// which no longer sees them.

// Cards carries out the changes of the cards of the network VM
// (agentclient.Client).
type Cards interface {
	SetWiFiEnabled(ctx context.Context, on bool) error
	ScanWiFi(ctx context.Context) error
	ConnectWiFi(ctx context.Context, login *agentv1.WifiLogin) error
	DisconnectWiFi(ctx context.Context) error
	ForgetWiFi(ctx context.Context, id string) error
	SetEthernetEnabled(ctx context.Context, mac string, on bool) error
	ConfigureEthernet(ctx context.Context, mac string, wired *agentv1.WiredSettings) error
	ConfigureWiFi(ctx context.Context, ssid []byte, wired *agentv1.WiredSettings) error
}

// cardsTime bounds a change asked of the agent.
const cardsTime = 15 * time.Second

// cards returns the state of the cards of the network VM, nil while the
// host keeps its cards.
func (h *Host) cards() *agentv1.NetworkVm {
	if h.NetworkVM == nil || h.Cards == nil {
		return nil
	}
	return h.NetworkVM()
}

// current is the network the interface shows: that of the network VM, or
// that of NetworkManager. The caller holds h.mu.
func (h *Host) current(vm *agentv1.NetworkVm) network {
	if vm == nil {
		return h.net
	}
	n := fromCards(vm)
	bars := map[string]int{}
	for i := range n.Networks {
		w := &n.Networks[i]
		previous, ok := h.bars[w.ID]
		if !ok {
			previous = -1
		}
		w.Bars = settings.SteadyBars(w.Signal, previous)
		bars[w.ID] = w.Bars
	}
	h.bars = bars
	settings.SortNetworks(n.Networks)
	return n
}

// fromCards is what the interface shows of the state of the network VM.
func fromCards(vm *agentv1.NetworkVm) network {
	n := network{}
	n.Networks, n.SavedNetworks, n.Ethernet, n.Tunnels = []settings.Network{}, []settings.SavedNetwork{}, []settings.EthernetInterface{}, []settings.Tunnel{}
	n.WiFiRadio = settings.WiFiRadio{Present: vm.WifiPresent, Enabled: vm.WifiEnabled, HardwareEnabled: vm.WifiHardwareEnabled,
		CanEnable: vm.WifiPresent && vm.WifiHardwareEnabled && !vm.WifiEnabled, CanDisable: vm.WifiPresent && vm.WifiEnabled, Scanning: vm.Scanning}
	if !vm.WifiPresent {
		n.NetworkError = noWiFiAdapter
	}
	active := ""
	for _, w := range vm.Networks {
		name := settings.DisplayName(string(w.Ssid), unnamedNetwork)
		if w.Active {
			active = name
		}
		n.connecting = n.connecting || w.Connecting
		n.Networks = append(n.Networks, settings.Network{ID: networkID(w.Ssid), Name: name, Active: w.Active, Connecting: w.Connecting, Weak: w.Weak, Forbidden: w.Forbidden, Signal: int(w.Signal),
			Security: cardsSecurity[w.Security], Saved: w.Saved, Refused: w.Refused, Failed: w.Failed, Organization: w.Organization, Imposed: w.Imposed, NoAddress: w.NoAddress, Address: wiredAddress(w.Address), AddressGiven: w.AddressGiven, AddressClosed: w.AddressClosed, Certificate: w.Certificate})
	}
	for _, s := range vm.Saved {
		n.SavedNetworks = append(n.SavedNetworks, settings.SavedNetwork{ID: networkID(s.Ssid), Name: settings.DisplayName(string(s.Ssid), unnamedNetwork), Secured: s.Secured, Imposed: s.Imposed})
	}
	settings.SortSaved(n.SavedNetworks)
	settings.MarkLookalikes(n.Networks, n.SavedNetworks)
	for _, e := range vm.Ethernet {
		i := settings.EthernetInterface{Name: e.Mac, Connection: "Connexion filaire", Connected: e.Connected, Enabled: e.Enabled,
			Carrier: e.Carrier, Managed: true, CanToggle: !e.Forbidden, Relayed: e.Relayed, Forbidden: e.Forbidden, USB: e.Usb,
			CanConfigure: !e.Forbidden, NoAddress: e.NoAddress, AsksLogin: e.AsksLogin, Address: wiredAddress(e.Address), AddressGiven: e.AddressGiven, AddressClosed: e.AddressClosed, Identity: e.Identity,
			Refused: e.Refused, Unreachable: e.Unreachable, Certificate: e.Certificate, Status: wiredStatus(e)}
		n.Ethernet = append(n.Ethernet, i)
	}
	if len(n.Ethernet) == 0 {
		n.EthernetError = noEthernet
	}
	joined := active != ""
	for _, e := range vm.Ethernet {
		joined = joined || e.Connected
	}
	n.Internet = map[agentv1.Connectivity]string{
		agentv1.Connectivity_CONNECTIVITY_NONE:      "none",
		agentv1.Connectivity_CONNECTIVITY_PORTAL:    "portal",
		agentv1.Connectivity_CONNECTIVITY_LIMITED:   "limited",
		agentv1.Connectivity_CONNECTIVITY_FULL:      "full",
		agentv1.Connectivity_CONNECTIVITY_IPV6_ONLY: "ipv6Only",
	}[vm.Connectivity]
	switch vm.Connectivity {
	case agentv1.Connectivity_CONNECTIVITY_FULL, agentv1.Connectivity_CONNECTIVITY_LIMITED, agentv1.Connectivity_CONNECTIVITY_IPV6_ONLY:
		n.online = true
	case agentv1.Connectivity_CONNECTIVITY_PORTAL:
		n.Portal = settings.Portal{Detected: true, Network: active}
	case agentv1.Connectivity_CONNECTIVITY_UNSPECIFIED:
		// Without a portal test, the network VM cannot tell: a network
		// joined is taken as reaching Internet.
		n.online = joined
	}
	switch {
	case vm.ConfigRefused:
		// It answers, but refused the last setting: not starting.
		n.NetworkError = "Le dernier réglage du réseau n’a pas pu être appliqué. Réessayez, ou revenez au réglage d’avant."
	case !vm.Connected:
		n.NetworkError = "Le réseau de cet ordinateur démarre…"
	}
	return n
}

// The security the interface shows of a network of the network VM.
var cardsSecurity = map[agentv1.WifiSecurity]string{
	agentv1.WifiSecurity_WIFI_SECURITY_OPEN:        "",
	agentv1.WifiSecurity_WIFI_SECURITY_PERSONAL:    "WPA2",
	agentv1.WifiSecurity_WIFI_SECURITY_ENTERPRISE:  settings.SecurityEnterprise,
	agentv1.WifiSecurity_WIFI_SECURITY_UNSUPPORTED: "WEP",
}

// onCards carries out change on the cards of the network VM, and reports
// whether they are the VM's.
func (h *Host) onCards(change func(ctx context.Context, c Cards) error) (bool, error) {
	if h.cards() == nil {
		return false, nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), cardsTime)
	defer cancel()
	err := change(ctx, h.Cards)
	if h.changed != nil {
		h.changed()
	}
	return true, err
}

// ssidOf reads the name of a network from its identifier.
func ssidOf(id string) ([]byte, error) {
	ssid, err := hex.DecodeString(id)
	if err != nil || len(ssid) == 0 {
		return nil, errors.New("Ce réseau n’est plus disponible. Actualisez la liste.")
	}
	return ssid, nil
}

// savedID is the identifier, for the agent, of the saved network id.
func savedID(vm *agentv1.NetworkVm, id string) (string, error) {
	for _, s := range vm.Saved {
		if networkID(s.Ssid) == id {
			return s.Id, nil
		}
	}
	return "", errors.New("Ce réseau n’est plus enregistré.")
}

// The methods of the enterprise sign-in.
var cardsMethods = map[string]agentv1.EnterpriseMethod{
	settings.MethodPEAP: agentv1.EnterpriseMethod_ENTERPRISE_METHOD_PEAP,
	settings.MethodTTLS: agentv1.EnterpriseMethod_ENTERPRISE_METHOD_TTLS,
}
