package agentclient

import (
	"context"

	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"google.golang.org/protobuf/proto"
)

// NetworkVM returns a copy of the state of the cards of the network system
// VM, nil while the host keeps its cards or the agent is unavailable: the
// interface then drives NetworkManager of the host itself.
func (c *Client) NetworkVM() *agentv1.NetworkVm {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.state.Available || c.networkVM == nil {
		return nil
	}
	return proto.Clone(c.networkVM).(*agentv1.NetworkVm)
}

// HostWifi returns the Wi-Fi networks in range that the agent keeps the
// NetworkManager of the host from joining, while the host keeps its cards;
// none while the agent is unavailable.
func (c *Client) HostWifi() []*agentv1.HostWifi {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.state.Available {
		return nil
	}
	list := make([]*agentv1.HostWifi, 0, len(c.hostWifi))
	for _, w := range c.hostWifi {
		list = append(list, proto.Clone(w).(*agentv1.HostWifi))
	}
	return list
}

// SetWiFiEnabled turns the Wi-Fi radio of the network VM on or off.
func (c *Client) SetWiFiEnabled(ctx context.Context, on bool) error {
	return c.call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_WIFI_SET_ENABLED, Enabled: on})
}

// ScanWiFi searches for the networks in range.
func (c *Client) ScanWiFi(ctx context.Context) error {
	return c.call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_WIFI_SCAN})
}

// ConnectWiFi joins a network: a saved one without secret, another one with
// its password or account, which the agent keeps.
func (c *Client) ConnectWiFi(ctx context.Context, login *agentv1.WifiLogin) error {
	return c.call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_WIFI_CONNECT, Wifi: login})
}

// DisconnectWiFi leaves the Wi-Fi network in use.
func (c *Client) DisconnectWiFi(ctx context.Context) error {
	return c.call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_WIFI_DISCONNECT})
}

// ForgetWiFi forgets the saved network id, with its secrets.
func (c *Client) ForgetWiFi(ctx context.Context, id string) error {
	return c.call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_WIFI_FORGET, Id: id})
}

// SetEthernetEnabled lets the Ethernet card mac connect, or keeps it off.
func (c *Client) SetEthernetEnabled(ctx context.Context, mac string, on bool) error {
	return c.call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_ETHERNET_SET_ENABLED, Id: mac, Enabled: on})
}

// ConfigureWiFi gives the saved Wi-Fi network ssid a fixed address or the
// automatic (agentv1.WiredSettings), and joins it again.
func (c *Client) ConfigureWiFi(ctx context.Context, ssid []byte, wired *agentv1.WiredSettings) error {
	return c.call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_WIFI_CONFIGURE, Wifi: &agentv1.WifiLogin{Ssid: ssid}, Wired: wired})
}

// ConfigureEthernet changes what the Ethernet card mac does instead of the
// automatic: a fixed address or none, an account or none (agentv1.WiredSettings).
func (c *Client) ConfigureEthernet(ctx context.Context, mac string, wired *agentv1.WiredSettings) error {
	return c.call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_ETHERNET_CONFIGURE, Id: mac, Wired: wired})
}

// StartHostPairing tells the agent, pairing agent of BlueZ while the host
// keeps its Bluetooth, that the person pairs the device address: refused
// when the rules refuse it.
func (c *Client) StartHostPairing(ctx context.Context, address string) error {
	return c.call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_HOST_BLUETOOTH_PAIR, Id: address, Enabled: true})
}

// EndHostPairing tells the agent that the pairing of address ended, and
// gives why it rejected it, empty if it did not.
func (c *Client) EndHostPairing(ctx context.Context, address string) (string, error) {
	response, err := c.exchange(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_HOST_BLUETOOTH_PAIR, Id: address})
	if err != nil {
		return "", err
	}
	return response.GetPairingRefusal(), nil
}

// ReadDisplays gives the last layout of the screens osixia-atoll-agent
// keeps on our ISO, empty before any (ARCHITECTURE.md 2.1).
func (c *Client) ReadDisplays(ctx context.Context) ([]byte, error) {
	response, err := c.exchange(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_READ_DISPLAYS})
	if err != nil {
		return nil, err
	}
	return response.GetDisplays(), nil
}

// SaveDisplays gives osixia-atoll-agent the layout of the screens to keep,
// on our ISO.
func (c *Client) SaveDisplays(ctx context.Context, layout []byte) error {
	return c.call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_SAVE_DISPLAYS, Displays: layout})
}
