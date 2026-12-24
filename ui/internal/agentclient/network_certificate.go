package agentclient

import (
	"context"
	"errors"

	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
)

// NetworkCertificate is the certificate of this computer for the enterprise
// networks: its state (networkCertificateStates), the request of its key,
// public, empty without one, and until when it holds or held, in Unix
// seconds, 0 without one.
type NetworkCertificate struct {
	State   string `json:"state"`
	Request string `json:"request"`
	Until   int64  `json:"until"`
}

var networkCertificateStates = map[agentv1.NetworkCertificateState]string{
	agentv1.NetworkCertificateState_NETWORK_CERTIFICATE_STATE_READY:       "ready",
	agentv1.NetworkCertificateState_NETWORK_CERTIFICATE_STATE_MISSING:     "missing",
	agentv1.NetworkCertificateState_NETWORK_CERTIFICATE_STATE_EXPIRED:     "expired",
	agentv1.NetworkCertificateState_NETWORK_CERTIFICATE_STATE_EARLY:       "early",
	agentv1.NetworkCertificateState_NETWORK_CERTIFICATE_STATE_OTHER_KEY:   "otherKey",
	agentv1.NetworkCertificateState_NETWORK_CERTIFICATE_STATE_UNSUPPORTED: "unsupported",
	agentv1.NetworkCertificateState_NETWORK_CERTIFICATE_STATE_BUSY:        "busy",
	agentv1.NetworkCertificateState_NETWORK_CERTIFICATE_STATE_KEY_LOST:    "keyLost",
}

func networkCertificateOf(c *agentv1.NetworkCertificate) *NetworkCertificate {
	if c == nil {
		return nil
	}
	state, ok := networkCertificateStates[c.State]
	if !ok {
		state = "busy"
	}
	return &NetworkCertificate{State: state, Request: c.Request, Until: c.Until}
}

// SaveNetworkRequest writes the request of the certificate on the key busID,
// and gives the path written; osixia-atoll-agent chooses the name and the
// content.
func (c *Client) SaveNetworkRequest(ctx context.Context, busID string) (string, error) {
	response, err := c.exchange(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_SAVE_NETWORK_REQUEST, UsbDevice: busID})
	if err != nil {
		return "", err
	}
	if len(response.UsbFiles) != 1 {
		return "", errors.New("La demande n’a pas pu être écrite sur la clé.")
	}
	return response.UsbFiles[0].Path, nil
}

// InstallNetworkCertificate has osixia-atoll-agent read the certificate f.
func (c *Client) InstallNetworkCertificate(ctx context.Context, f USBFile) error {
	return c.call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_INSTALL_NETWORK_CERTIFICATE, UsbFile: f.agent()})
}

// ChangeNetworkKey has osixia-atoll-agent make another key.
func (c *Client) ChangeNetworkKey(ctx context.Context) error {
	return c.call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_CHANGE_NETWORK_KEY})
}
