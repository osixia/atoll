package agentclient

import (
	"context"
	"errors"
	"github.com/osixia/atoll/contracts/agentipc"
	"github.com/osixia/atoll/contracts/systemfetch"

	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"github.com/osixia/atoll/contracts/installmedia"
)

// This limited response is not a snapshot. Never publish it as one.
func (c *Client) IsletAuthorities(ctx context.Context) ([]byte, error) {
	ipc := c.IPC
	if ipc == nil {
		ipc = agentipc.Client{}
	}
	r, err := ipc.Call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_ISLET_AUTHORITIES})
	if err != nil {
		return nil, err
	}
	if r == nil || r.Error != "" || len(r.IsletAuthorities) == 0 || len(r.IsletAuthorities) > systemfetch.TrustSize {
		return nil, systemfetch.ErrInvalid
	}
	return r.IsletAuthorities, nil
}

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

// ReturnSystem has the next start go back to version, the one before the
// last update; WithdrawSystemReturn gives it up before that start.
func (c *Client) ReturnSystem(ctx context.Context, version string) error {
	if !installmedia.ValidVersion(version) {
		return errors.New("La version précédente n’est plus disponible sur cet ordinateur.")
	}
	_, err := c.request(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_RETURN_SYSTEM, SystemUpdateVersion: version})
	return err
}

func (c *Client) WithdrawSystemReturn(ctx context.Context) error {
	_, err := c.request(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_WITHDRAW_SYSTEM_RETURN})
	return err
}

type SystemProgress struct {
	ReadBytes uint64 `json:"readBytes,omitempty"`
	KeyBytes  uint64 `json:"keyBytes,omitempty"`
}

func (c *Client) SystemProgress() SystemProgress {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.progress
}
