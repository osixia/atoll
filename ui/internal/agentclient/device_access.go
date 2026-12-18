package agentclient

import (
	"context"
	"errors"

	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"github.com/osixia/atoll/ui/internal/settings"
)

func (c *Client) DeviceAccess() settings.DeviceAccess {
	c.mu.Lock()
	defer c.mu.Unlock()
	r := settings.DeviceAccess{Available: c.state.Available && c.deviceAccess != nil, USBEnabled: true, CameraEnabled: true,
		MicrophoneEnabled: true, SpeakersEnabled: true}
	if c.deviceAccess != nil {
		r.USBEnabled, r.CameraEnabled = !c.deviceAccess.UsbDisabled, !c.deviceAccess.CameraDisabled
		r.MicrophoneEnabled, r.SpeakersEnabled = !c.deviceAccess.MicrophoneDisabled, !c.deviceAccess.SpeakersDisabled
		r.MicrophoneImposed, r.SpeakersImposed = c.deviceAccess.MicrophoneImposed, c.deviceAccess.SpeakersImposed
		r.USBImposed, r.CameraImposed = c.deviceAccess.UsbImposed, c.deviceAccess.CameraImposed
	}
	return r
}

func (c *Client) SetDeviceAccess(ctx context.Context, kind string, enabled bool) error {
	if kind != "usb" && kind != "camera" && kind != "microphone" && kind != "speakers" {
		return errors.New("Type de périphérique inconnu.")
	}
	if !c.DeviceAccess().Available {
		return errors.New("Ce réglage nécessite la mise à jour du service Osixia Atoll.")
	}
	return c.call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_SET_DEVICE_ACCESS, Id: kind, Enabled: enabled})
}

// IsletSpeakers stays closed with an older or unavailable agent.
func (c *Client) IsletSpeakers(id string, fallback bool) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.state.Available || !c.deviceAccess.GetSpeakerRelay() || c.deviceAccess.SpeakersDisabled {
		return false
	}
	if on, ok := c.deviceAccess.IsletSpeakers[id]; ok {
		return on
	}
	return fallback
}

func (c *Client) SetIsletSpeakers(ctx context.Context, id string, on bool) error {
	return c.call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_SET_ISLET_SPEAKERS, Environment: id, Enabled: on})
}
