package desktop

import (
	"context"
	"errors"
	"time"

	"github.com/osixia/atoll/ui/internal/settings"
)

func (a *App) deviceAccess() settings.DeviceAccess {
	if a.Agent != nil {
		return a.Agent.DeviceAccess()
	}
	return settings.DeviceAccess{USBEnabled: true, CameraEnabled: true, MicrophoneEnabled: true, SpeakersEnabled: true}
}

func (p *API) SetDeviceAccess(kind string, enabled bool) error {
	a := p.app
	if kind != "usb" && kind != "camera" && kind != "microphone" && kind != "speakers" {
		return errors.New("Type de périphérique inconnu.")
	}
	if a.Agent == nil {
		return errors.New("Le service Osixia Atoll ne répond pas.")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if err := a.Agent.SetDeviceAccess(ctx, kind, enabled); err != nil {
		return err
	}
	err := a.Settings.Harden(a.hardening())
	a.NetworkChanged()
	if a.Sound != nil {
		a.Sound.Apply()
	}
	return err
}
