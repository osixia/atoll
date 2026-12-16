package agentclient

import (
	"context"
	"errors"

	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"github.com/osixia/atoll/contracts/installmedia"
)

// The agent selects the publication and verifies every response.
func (c *Client) CheckSystemUpdate(ctx context.Context) (string, error) {
	return c.checkSystemOffer(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_CHECK_SYSTEM_UPDATE})
}

func (c *Client) PrepareSystemUpdate(ctx context.Context, file *USBFile, version string) (string, error) {
	if !installmedia.ValidVersion(version) {
		return "", errors.New("Vérifiez la version de la mise à jour.")
	}
	req := &agentv1.Request{Action: agentv1.Action_ACTION_PREPARE_SYSTEM_UPDATE, SystemUpdateVersion: version}
	if file != nil {
		req.UsbFile = file.agent()
	}
	return c.checkSystemOffer(ctx, req)
}

// CheckUSBSystemUpdate leaves both the ISO and the key to the USB VM.
func (c *Client) CheckUSBSystemUpdate(ctx context.Context, file USBFile) (string, error) {
	return c.checkSystemOffer(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_CHECK_SYSTEM_UPDATE, UsbFile: file.agent()})
}

func (c *Client) checkSystemOffer(ctx context.Context, req *agentv1.Request) (string, error) {
	// A transfer must not hold the lock of interactive requests for hours.
	reply, err := c.request(ctx, req)
	if err != nil {
		return "", err
	}
	if reply != nil && req.Action == agentv1.Action_ACTION_CHECK_SYSTEM_UPDATE && req.UsbFile == nil && reply.SystemUpdateVersion == "" {
		return "", nil
	}
	if !installmedia.ValidVersion(reply.GetSystemUpdateVersion()) || req.SystemUpdateVersion != "" && reply.SystemUpdateVersion != req.SystemUpdateVersion {
		return "", errors.New("invalid system update response")
	}
	return reply.SystemUpdateVersion, nil
}

func (c *Client) WriteSystemUpdateKey(ctx context.Context, bus string) (string, error) {
	return c.checkSystemOffer(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_WRITE_SYSTEM_UPDATE_KEY, UsbDevice: bus})
}
