package main

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"github.com/osixia/atoll/contracts/policy"
	"google.golang.org/protobuf/proto"
)

type accessUSBFixture struct {
	state    *agentv1.UsbVm
	detached []string
}

func (u *accessUSBFixture) Agent() *agentv1.UsbVm { return proto.Clone(u.state).(*agentv1.UsbVm) }
func (u *accessUSBFixture) Detach(id string) {
	u.detached = append(u.detached, id)
	for _, d := range u.state.Devices {
		if d.BusId == id {
			d.Environment = ""
		}
	}
}

func TestGlobalDeviceAccessRevokesAndPersists(t *testing.T) {
	path := filepath.Join(t.TempDir(), "device-access.pb")
	s, err := openDeviceAccess(testFiles(t, path))
	if err != nil {
		t.Fatal(err)
	}
	usb := &accessUSBFixture{state: &agentv1.UsbVm{Connected: true, Devices: []*agentv1.UsbDevice{
		{BusId: "1-1", Environment: "debian", Interfaces: []*agentv1.UsbInterface{{Class: 0x0e}, {Class: 1}}},
		{BusId: "1-2", Environment: "ubuntu", DeviceClass: 8},
	}}}
	attached := 0
	call := enforceDeviceAccess(func(_ context.Context, req *agentv1.Request) *agentv1.Response {
		if req.Action == agentv1.Action_ACTION_USB_ATTACH {
			attached++
		}
		return &agentv1.Response{}
	}, usb, s)
	r := call(context.Background(), &agentv1.Request{Action: agentv1.Action_ACTION_SET_DEVICE_ACCESS, Id: "camera", Enabled: false})
	if r.Error != "" || !r.DeviceAccess.CameraDisabled || r.DeviceAccess.UsbDisabled || len(usb.detached) != 1 || usb.detached[0] != "1-1" {
		t.Fatalf("camera revocation: %v, %v", r, usb.detached)
	}
	if r := call(context.Background(), &agentv1.Request{Action: agentv1.Action_ACTION_USB_ATTACH, Id: "1-1"}); r.Error == "" || attached != 0 {
		t.Fatal("camera reattached while disabled")
	}
	if r := call(context.Background(), &agentv1.Request{Action: agentv1.Action_ACTION_USB_ATTACH, Id: "1-2"}); r.Error != "" || attached != 1 {
		t.Fatal("camera switch blocked unrelated USB")
	}
	r = call(context.Background(), &agentv1.Request{Action: agentv1.Action_ACTION_SET_DEVICE_ACCESS, Id: "usb", Enabled: false})
	if r.Error != "" || !r.DeviceAccess.UsbDisabled || usb.state.Devices[1].Environment != "" {
		t.Fatal("USB revocation failed", r)
	}
	if r := call(context.Background(), &agentv1.Request{Action: agentv1.Action_ACTION_USB_ATTACH, Id: "1-2"}); r.Error == "" || attached != 1 {
		t.Fatal("USB reattached while disabled")
	}
	reloaded, err := openDeviceAccess(testFiles(t, path))
	if err != nil || !reloaded.state.UsbDisabled || !reloaded.state.CameraDisabled {
		t.Fatal("restrictions lost on agent restart", err)
	}
	info, _ := os.Stat(path)
	if info.Mode().Perm() != 0o600 {
		t.Fatal("access state is not private")
	}
	r = call(context.Background(), &agentv1.Request{Action: agentv1.Action_ACTION_SET_DEVICE_ACCESS, Id: "usb", Enabled: true})
	if r.DeviceAccess.UsbDisabled || !r.DeviceAccess.CameraDisabled {
		t.Fatal("USB re-enable lost camera preference")
	}
}

func TestGlobalDeviceAccessRefusesUnknownActionsAndInvalidState(t *testing.T) {
	path := filepath.Join(t.TempDir(), "device-access.pb")
	s, _ := openDeviceAccess(testFiles(t, path))
	call := enforceDeviceAccess(func(context.Context, *agentv1.Request) *agentv1.Response { return &agentv1.Response{} }, nil, s)
	r := call(context.Background(), &agentv1.Request{Action: agentv1.Action_ACTION_SET_DEVICE_ACCESS, Id: "../../arbitrary", Enabled: false})
	if r.Error == "" {
		t.Fatal("unknown device kind accepted")
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("invalid action changed the store")
	}
	if err := os.WriteFile(path, []byte{0xff}, 0o600); err != nil {
		t.Fatal(err)
	}
	// Changed by the person in their space: the values of the computer,
	// within the policy, never what it refuses (links: personaldir).
	invalid, err := openDeviceAccess(testFiles(t, path))
	if err != nil || invalid.state.UsbDisabled || invalid.state.CameraDisabled {
		t.Fatalf("invalid state: %v, %v", invalid.state, err)
	}
	invalid.given = func() policy.Policy {
		return policy.Policy{USB: &policy.Setting[policy.Permission]{Value: false, Imposed: true}}
	}
	if !invalid.effective().UsbDisabled {
		t.Fatal("invalid state let in what the policy refuses")
	}
}

func TestComputerMicrophoneOffEmptiesCaptureAndKeepsWebcamsOut(t *testing.T) {
	path := filepath.Join(t.TempDir(), "device-access.pb")
	s, err := openDeviceAccess(testFiles(t, path))
	if err != nil {
		t.Fatal(err)
	}
	usb := &accessUSBFixture{state: &agentv1.UsbVm{Connected: true, Devices: []*agentv1.UsbDevice{
		{BusId: "1-1", Environment: "debian", Interfaces: []*agentv1.UsbInterface{{Class: 0x0e}, {Class: 1}}},
		{BusId: "1-2", Environment: "debian", Interfaces: []*agentv1.UsbInterface{{Class: 0x0e}}},
	}}}
	call := enforceDeviceAccess(func(context.Context, *agentv1.Request) *agentv1.Response {
		return &agentv1.Response{CaptureChoice: true, CaptureAllowed: []string{"debian"}}
	}, usb, s)
	r := call(context.Background(), &agentv1.Request{Action: agentv1.Action_ACTION_SET_DEVICE_ACCESS, Id: "microphone", Enabled: false})
	if r.Error != "" || !r.DeviceAccess.MicrophoneDisabled || len(r.CaptureAllowed) != 0 {
		t.Fatalf("microphone still given: %v", r)
	}
	if len(usb.detached) != 1 || usb.detached[0] != "1-1" {
		t.Fatalf("webcam with a microphone kept, or a plain one taken: %v", usb.detached)
	}
	if r := call(context.Background(), &agentv1.Request{Action: agentv1.Action_ACTION_SNAPSHOT}); len(r.CaptureAllowed) != 0 {
		t.Fatal("a snapshot gives the microphone back")
	}
	if r := call(context.Background(), &agentv1.Request{Action: agentv1.Action_ACTION_USB_ATTACH, Id: "1-1"}); r.Error == "" {
		t.Fatal("webcam with a microphone attached while it is off")
	}
	r = call(context.Background(), &agentv1.Request{Action: agentv1.Action_ACTION_SET_DEVICE_ACCESS, Id: "speakers", Enabled: false})
	if !r.DeviceAccess.SpeakersDisabled || !r.DeviceAccess.MicrophoneDisabled {
		t.Fatal("speakers switch lost", r)
	}
	if reloaded, err := openDeviceAccess(testFiles(t, path)); err != nil || !reloaded.state.MicrophoneDisabled || !reloaded.state.SpeakersDisabled {
		t.Fatal("sound switches lost on agent restart", err)
	}
	r = call(context.Background(), &agentv1.Request{Action: agentv1.Action_ACTION_SET_DEVICE_ACCESS, Id: "microphone", Enabled: true})
	if len(r.CaptureAllowed) != 1 {
		t.Fatal("choice of the islet lost when the microphone comes back")
	}
}

// The policy over the switches of the person: imposed off,
// nothing gives the microphone back and the webcam with one leaves at the
// change; proposed, it sets the switch until the person chooses.
func TestComputerSoundFollowsPolicy(t *testing.T) {
	s, err := openDeviceAccess(testFiles(t, filepath.Join(t.TempDir(), "device-access.pb")))
	if err != nil {
		t.Fatal(err)
	}
	var microphone, speakers *policy.Setting[policy.Permission]
	s.given = func() policy.Policy { return policy.Policy{Microphone: microphone, Speakers: speakers} }
	usb := &accessUSBFixture{state: &agentv1.UsbVm{Connected: true, Devices: []*agentv1.UsbDevice{
		{BusId: "1-1", Environment: "debian", Interfaces: []*agentv1.UsbInterface{{Class: 0x0e}, {Class: 1}}},
	}}}
	call := enforceDeviceAccess(func(context.Context, *agentv1.Request) *agentv1.Response {
		return &agentv1.Response{CaptureChoice: true, CaptureAllowed: []string{"debian"}}
	}, usb, s)
	speakers = &policy.Setting[policy.Permission]{Value: false}
	if r := call(context.Background(), &agentv1.Request{Action: agentv1.Action_ACTION_SNAPSHOT}); !r.DeviceAccess.SpeakersDisabled || r.DeviceAccess.SpeakersImposed {
		t.Fatal("proposed off not applied", r.DeviceAccess)
	}
	if r := call(context.Background(), &agentv1.Request{Action: agentv1.Action_ACTION_SET_DEVICE_ACCESS, Id: "speakers", Enabled: true}); r.Error != "" || r.DeviceAccess.SpeakersDisabled {
		t.Fatal("the choice of the person lost to a proposal", r)
	}
	microphone = &policy.Setting[policy.Permission]{Value: false, Imposed: true}
	s.recheck(usb)
	if len(usb.detached) != 1 {
		t.Fatal("webcam with a microphone kept after the policy cut it")
	}
	r := call(context.Background(), &agentv1.Request{Action: agentv1.Action_ACTION_SET_DEVICE_ACCESS, Id: "microphone", Enabled: true})
	if r.Error == "" || !r.DeviceAccess.MicrophoneDisabled || !r.DeviceAccess.MicrophoneImposed || len(r.CaptureAllowed) != 0 {
		t.Fatal("microphone given back against the policy", r)
	}
	microphone = nil
	if r := call(context.Background(), &agentv1.Request{Action: agentv1.Action_ACTION_SNAPSHOT}); r.DeviceAccess.MicrophoneDisabled || len(r.CaptureAllowed) != 1 {
		t.Fatal("microphone still cut once the policy no longer does", r)
	}
}

// The USB and the camera of the computer, imposed off by the policy: no
// islet receives a device, the camera leaves at the change, and the person
// may not give them back.
func TestComputerUSBAndCameraFollowPolicy(t *testing.T) {
	s, err := openDeviceAccess(testFiles(t, filepath.Join(t.TempDir(), "device-access.pb")))
	if err != nil {
		t.Fatal(err)
	}
	var p policy.Policy
	s.given = func() policy.Policy { return p }
	usb := &accessUSBFixture{state: &agentv1.UsbVm{Connected: true, Devices: []*agentv1.UsbDevice{
		{BusId: "1-1", Environment: "debian", Interfaces: []*agentv1.UsbInterface{{Class: 0x0e}}},
	}}}
	camera := usb.state.Devices[0]
	if s.refused(camera) {
		t.Fatal("refused without the policy")
	}
	p.Camera = &policy.Setting[policy.Permission]{Value: false, Imposed: true}
	s.recheck(usb)
	if len(usb.detached) != 1 || !s.refused(camera) {
		t.Fatal("the camera kept after the policy cut it")
	}
	if err := s.set("camera", true, usb); err == nil {
		t.Fatal("the camera given back against the policy")
	}
	p = policy.Policy{USB: &policy.Setting[policy.Permission]{Value: false}}
	if !s.refused(&agentv1.UsbDevice{BusId: "1-2"}) || s.effective().UsbImposed {
		t.Fatal("proposed off not applied")
	}
	if err := s.set("usb", true, usb); err != nil || s.refused(&agentv1.UsbDevice{BusId: "1-2"}) {
		t.Fatalf("the choice of the person lost to a proposal: %v", err)
	}
}
