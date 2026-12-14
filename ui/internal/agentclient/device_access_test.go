package agentclient

import (
	"context"
	"errors"
	"testing"

	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
)

func TestDeviceAccessRequiresCapabilityAndRetainsRestrictions(t *testing.T) {
	c, ipc := clientFixture()
	if err := c.call(context.Background(), &agentv1.Request{}); err != nil {
		t.Fatal(err)
	}
	if c.DeviceAccess().Available || c.SetDeviceAccess(context.Background(), "usb", false) == nil {
		t.Fatal("older agent granted a control it cannot enforce")
	}
	if c.SetDeviceAccess(context.Background(), "microphone", false) == nil {
		t.Fatal("older agent granted a microphone switch it cannot enforce")
	}
	ipc.response.DeviceAccess = &agentv1.DeviceAccess{UsbDisabled: true, CameraDisabled: true, MicrophoneDisabled: true, SpeakersDisabled: true}
	if err := c.call(context.Background(), &agentv1.Request{}); err != nil {
		t.Fatal(err)
	}
	if got := c.DeviceAccess(); !got.Available || got.USBEnabled || got.CameraEnabled || got.MicrophoneEnabled || got.SpeakersEnabled {
		t.Fatal(got)
	}
	ipc.response, ipc.err = nil, errors.New("agent stopped")
	_ = c.call(context.Background(), &agentv1.Request{})
	if got := c.DeviceAccess(); got.Available || got.USBEnabled || got.CameraEnabled || got.MicrophoneEnabled || got.SpeakersEnabled {
		t.Fatal("lost restrictions during disconnect", got)
	}
}
