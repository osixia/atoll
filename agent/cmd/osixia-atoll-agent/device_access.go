package main

import (
	"context"
	"errors"
	"log"
	"os"
	"slices"
	"sync"

	"github.com/osixia/atoll/agent/internal/mdmjournal"
	"github.com/osixia/atoll/agent/internal/personaldir"
	"github.com/osixia/atoll/agent/internal/usbvm"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"github.com/osixia/atoll/contracts/policy"
	"github.com/osixia/atoll/contracts/strict"
	"google.golang.org/protobuf/proto"
)

// One lock serializes attachment with revocation. The trusted store stays
// separate from VPN configuration; a malformed/missing response grants nothing.
type deviceAccess struct {
	mu sync.Mutex
	// files is the folder of osixia-atoll-agent in the space of the person open
	// (ARCHITECTURE.md 2.1), Closed before it opens.
	files personaldir.Files
	state *agentv1.DeviceAccess
	// given is the policy that applies, for what it gives the USB devices,
	// the camera, the microphone and the speakers of the computer; nil
	// without (ARCHITECTURE.md 10.1).
	given    func() policy.Policy
	islets   func() func(string) policy.Islet
	owns     func(string) bool
	admitted func() bool
	// captures tells whether an islet is given the microphone, within the
	// policy (the network service keeps that choice).
	captures func(string) bool
	// playing and capturing are the islets whose sound relay may run.
	playing, capturing map[string]*managedIslet
	// startRelay starts a sound relay (startSoundRelay; tests replace it).
	startRelay func(mode string, in, out *os.File) (func(), error)
}

// switchOff is a switch of the computer as it applies: imposed off by the
// policy, off whatever the person chose; proposed, the policy until she
// chooses; else hers.
func switchOff(disabled, chosen bool, given *policy.Setting[policy.Permission]) (off, imposed bool) {
	switch {
	case given != nil && given.Imposed && !bool(given.Value):
		return true, true
	case given != nil && !chosen:
		return !bool(given.Value), false
	}
	return disabled, false
}

// effective is the state that applies, which every decision reads and every
// response gives: the person's within the policy.
func (s *deviceAccess) effective() *agentv1.DeviceAccess {
	e := proto.Clone(s.state).(*agentv1.DeviceAccess)
	var p policy.Policy
	if s.given != nil {
		p = s.given()
	}
	p = p.Normalized()
	e.UsbDisabled, e.UsbImposed = switchOff(s.state.UsbDisabled, s.state.UsbChosen, p.USB)
	e.CameraDisabled, e.CameraImposed = switchOff(s.state.CameraDisabled, s.state.CameraChosen, p.Camera)
	e.MicrophoneDisabled, e.MicrophoneImposed = switchOff(s.state.MicrophoneDisabled, s.state.MicrophoneChosen, p.Microphone)
	e.SpeakersDisabled, e.SpeakersImposed = switchOff(s.state.SpeakersDisabled, s.state.SpeakersChosen, p.Speakers)
	return e
}

// deviceAccessFile is the switches of the person in the folder of osixia-atoll-agent.
const deviceAccessFile = "device-access.pb"
const maxDeviceAccessBytes = 4096

func openDeviceAccess(files personaldir.Files) (*deviceAccess, error) {
	return &deviceAccess{files: files, state: readDeviceAccess(files)}, nil
}

// readDeviceAccess reads the switches of the person; missing or not valid,
// those of the computer: the folder is theirs to change.
func readDeviceAccess(files personaldir.Files) *agentv1.DeviceAccess {
	state := &agentv1.DeviceAccess{}
	data, err := files.Read(deviceAccessFile, maxDeviceAccessBytes)
	if errors.Is(err, os.ErrNotExist) {
		return state
	}
	if err == nil {
		err = strict.Unmarshal(data, state)
		state.SpeakerRelay = false
		for id := range state.IsletSpeakers {
			if !managedIsletID.MatchString(id) {
				delete(state.IsletSpeakers, id)
			}
		}
	}
	if err != nil {
		log.Printf("device access of the person not read: %v", err)
		return &agentv1.DeviceAccess{}
	}
	return state
}

// reload takes the switches of the space now open, or those of the
// computer, and takes from the islets what they refuse now.
func (s *deviceAccess) reload(files personaldir.Files, usb deviceAccessUSB) {
	state := readDeviceAccess(files)
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, d := range s.playing {
		d.speaker.closeStream()
	}
	for _, d := range s.capturing {
		d.microphone.closeStream()
	}
	s.playing, s.capturing = nil, nil
	s.files, s.state = files, state
	s.revoke(usb)
}

func cameraDevice(d *agentv1.UsbDevice) bool {
	if d.DeviceClass == 0x0e {
		return true
	}
	for _, i := range d.Interfaces {
		if i.Class == 0x0e {
			return true
		}
	}
	return false
}

// audioInterface tells a device that carries sound: a webcam with its
// microphone, the only one given to an islet with it (ARCHITECTURE.md 10.4).
func audioInterface(d *agentv1.UsbDevice) bool {
	return d.Capture || d.Playback || d.DeviceClass == 0x01 || slices.ContainsFunc(d.Interfaces, func(i *agentv1.UsbInterface) bool { return i.Class == 0x01 })
}

func (s *deviceAccess) refused(d *agentv1.UsbDevice) bool {
	e := s.effective()
	return e.UsbDisabled || cameraDevice(d) && (e.CameraDisabled || e.MicrophoneDisabled && audioInterface(d))
}

// recheck takes from the islets what the state that applies refuses now,
// after a change of the policy.
func (s *deviceAccess) recheck(usb deviceAccessUSB) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.revoke(usb)
}

func (s *deviceAccess) revoke(usb deviceAccessUSB) {
	s.revokeSound()
	if usb == nil {
		return
	}
	for _, d := range usb.Agent().Devices {
		if d.Environment != "" && s.refused(d) {
			usb.Detach(d.BusId)
		}
	}
}

type deviceAccessUSB interface {
	Agent() *agentv1.UsbVm
	Detach(string)
}

func (s *deviceAccess) set(kind string, enabled bool, usb deviceAccessUSB) error {
	next := proto.Clone(s.state).(*agentv1.DeviceAccess)
	switch kind {
	case "usb", "camera", "microphone", "speakers":
		e := s.effective()
		if enabled && (kind == "usb" && e.UsbImposed || kind == "camera" && e.CameraImposed || kind == "microphone" && e.MicrophoneImposed || kind == "speakers" && e.SpeakersImposed) {
			return errors.New("Ce réglage est imposé sur cet ordinateur.")
		}
		switch kind {
		case "usb":
			next.UsbDisabled, next.UsbChosen = !enabled, true
		case "camera":
			next.CameraDisabled, next.CameraChosen = !enabled, true
		case "microphone":
			next.MicrophoneDisabled, next.MicrophoneChosen = !enabled, true
		default:
			next.SpeakersDisabled, next.SpeakersChosen = !enabled, true
		}
	default:
		return errors.New("Type de périphérique inconnu.")
	}
	return s.save(next, usb)
}

func (s *deviceAccess) save(next *agentv1.DeviceAccess, usb deviceAccessUSB) error {
	next.SpeakerRelay = false
	if proto.Equal(next, s.state) {
		return nil
	}
	data, err := proto.Marshal(next)
	if err != nil {
		return err
	}
	if len(data) > maxDeviceAccessBytes {
		return errors.New("Trop de réglages de son.")
	}
	if err := s.files.Write(deviceAccessFile, data); err != nil {
		return err
	}
	s.state = next
	// Closing the relays also closes every connected QEMU stream. No guest
	// acknowledgement or UI cooperation is required for this revocation.
	s.revoke(usb)
	return nil
}

func withDeviceAccess(call func(context.Context, *agentv1.Request) *agentv1.Response, usbNow func() *usbvm.Manager, s *deviceAccess) func(context.Context, *agentv1.Request) *agentv1.Response {
	return enforceDeviceAccess(call, usbOfTheMoment{usbNow}, s)
}

// usbOfTheMoment is the USB VM running now, which may come and go
// (ARCHITECTURE.md 11.6.5): without one, no device to list or detach.
type usbOfTheMoment struct{ now func() *usbvm.Manager }

func (u usbOfTheMoment) Agent() *agentv1.UsbVm {
	if m := u.now(); m != nil {
		return m.Agent()
	}
	return &agentv1.UsbVm{}
}

func (u usbOfTheMoment) Detach(busID string) {
	if m := u.now(); m != nil {
		m.Detach(busID)
	}
}

func enforceDeviceAccess(call func(context.Context, *agentv1.Request) *agentv1.Response, usb deviceAccessUSB, s *deviceAccess) func(context.Context, *agentv1.Request) *agentv1.Response {
	return func(ctx context.Context, req *agentv1.Request) *agentv1.Response {
		// Keep the file-reading path as small as before. Guest-access switches
		// do not turn off host keyboards, storage reading or USB audio.
		if req.Action == agentv1.Action_ACTION_USB_READ {
			return call(ctx, req)
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		var err error
		if req.Action == agentv1.Action_ACTION_SET_ISLET_SPEAKERS {
			err = s.setSpeaker(req.Environment, req.Enabled)
			req = &agentv1.Request{ProtocolVersion: req.ProtocolVersion, Action: agentv1.Action_ACTION_SNAPSHOT}
		}
		if req.Action == agentv1.Action_ACTION_SET_DEVICE_ACCESS {
			err = s.set(req.Id, req.Enabled, usb)
			req = &agentv1.Request{ProtocolVersion: req.ProtocolVersion, Action: agentv1.Action_ACTION_SNAPSHOT}
		}
		if req.Action == agentv1.Action_ACTION_USB_ATTACH && usb != nil {
			for _, d := range usb.Agent().Devices {
				if d.BusId == req.Id && s.refused(d) {
					auditUSB(d, req.Environment, mdmjournal.DeviceRefused, mdmjournal.ReasonAccessOff)
					err = errors.New("L’accès à ce périphérique est désactivé sur cet ordinateur.")
					req = &agentv1.Request{ProtocolVersion: req.ProtocolVersion, Action: agentv1.Action_ACTION_SNAPSHOT}
					break
				}
			}
		}
		response := call(ctx, req)
		// A microphone taken back (ACTION_SET_CAPTURE, its islet
		// stopped…) is cut before the response.
		s.revokeSound()
		response.DeviceAccess = s.effective()
		response.DeviceAccess.SpeakerRelay = s.speakerAvailable()
		// The microphone of the computer off, no islet captures, whatever it
		// was given: the interface asks for no relay outside this list.
		if response.DeviceAccess.MicrophoneDisabled {
			response.CaptureAllowed = nil
		}
		if err != nil {
			response.Error = err.Error()
		}
		return response
	}
}
