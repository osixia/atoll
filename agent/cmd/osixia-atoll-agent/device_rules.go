package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"os"
	"sync"

	"github.com/osixia/atoll/agent/internal/mdmjournal"
	"github.com/osixia/atoll/agent/internal/personaldir"
	"github.com/osixia/atoll/agent/internal/usbvm"
	"github.com/osixia/atoll/contracts/devices"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"github.com/osixia/atoll/contracts/policy"
	"github.com/osixia/atoll/contracts/strict"
	"google.golang.org/protobuf/proto"
)

// maxRuleIslets bounds the islets the rules of the devices name.
const maxRuleIslets = 64

// deviceRules keeps the rules of the person for the devices (ARCHITECTURE.md
// 10.4) and decides with them each attachment of a device of the USB VM to
// an islet: osixia-atoll-agent, not the interface, refuses what they refuse.
type deviceRules struct {
	changed func()

	mu sync.Mutex
	// files is the folder of osixia-atoll-agent in the space of the person open
	// (ARCHITECTURE.md 2.1), Closed before it opens.
	files personaldir.Files
	rules *agentv1.DeviceRules
	// known tells whether an islet is trusted; the rules of another are
	// left out.
	known func(id string) bool
	// given is the rules the policy gives every islet, nil without
	// (ARCHITECTURE.md 8), read apart from the person's.
	given func() devices.Rules
	// isletsGiven gives what the policy gives the islets for their devices,
	// read once for each use, nil without.
	isletsGiven func() func(id string) *policy.IsletDevices
	// islets are the islets trusted, those a bus of which the policy closes shown in
	// every response even without rules of the person.
	islets func() []string
	// usb is the USB VM of the moment, given by enforceDeviceRules.
	usb deviceAccessUSB
}

// errImposedDevices refuses to open a bus the policy closes to an islet.
var errImposedDevices = errors.New("Ce réglage est imposé sur cet ordinateur.")

// sides are the rules of the policy and of the person for the islet
// environment, "" for the computer. Called with s.mu held.
func (s *deviceRules) sides(environment string) (given, mine devices.Places) {
	if s.given != nil {
		given.All = s.given()
	}
	mine.All = ruleSet(s.rules.GetComputer())
	if environment != "" {
		if imposed := s.imposedNow()(environment); imposed != nil {
			given.Islet = imposed.Rules
		}
		mine.Islet = ruleSet(s.rules.GetIslets()[environment].GetRules())
	}
	return given, mine
}

// applied is the rules of the person, with the buses the policy closes to
// each islet, for the interface, which reads the rules of the policy there.
// Called with s.mu held.
func (s *deviceRules) applied() *agentv1.DeviceRules {
	r := proto.Clone(s.rules).(*agentv1.DeviceRules)
	if s.islets == nil {
		return r
	}
	imposedOn := s.imposedNow()
	for _, id := range s.islets() {
		imposed := imposedOn(id)
		if imposed == nil || imposed.USB && imposed.Bluetooth {
			continue
		}
		if r.Islets == nil {
			r.Islets = map[string]*agentv1.IsletDeviceRules{}
		}
		if r.Islets[id] == nil {
			r.Islets[id] = &agentv1.IsletDeviceRules{}
		}
		r.Islets[id].UsbClosed = r.Islets[id].UsbClosed || !imposed.USB
		r.Islets[id].BluetoothClosed = r.Islets[id].BluetoothClosed || !imposed.Bluetooth
	}
	return r
}

// imposedNow gives what the policy imposes on the devices of an islet, nil
// when it imposes nothing, the policy read once. Called with s.mu held.
func (s *deviceRules) imposedNow() func(id string) *policy.IsletDevices {
	if s.isletsGiven == nil {
		return func(string) *policy.IsletDevices { return nil }
	}
	return s.isletsGiven()
}

// opensIslets tells whether next opens to an islet a bus the policy closes.
// Called with s.mu held.
func (s *deviceRules) opensIslets(next *agentv1.DeviceRules) bool {
	imposedOn := s.imposedNow()
	for id, islet := range next.Islets {
		if imposed := imposedOn(id); imposed != nil && (!islet.GetUsbClosed() && !imposed.USB || !islet.GetBluetoothClosed() && !imposed.Bluetooth) {
			return true
		}
	}
	return false
}

// bluetoothRefusal tells why the rules refuse the Bluetooth device of
// address and icon, of the kind its class declares; empty when they do not.
func (s *deviceRules) bluetoothRefusal(address, icon string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	given, mine := s.sides("")
	return devices.Refusal(given, mine, devices.BluetoothKind(icon), devices.BusBluetooth, "bluetooth:"+address, false)
}

// recheck applies the rules again after the policy changed: the devices
// they no longer let in come back to the computer; the Bluetooth VM
// disconnects those of its own at its next state, within seconds.
func (s *deviceRules) recheck() {
	s.mu.Lock()
	s.takeBack(s.usb)
	s.mu.Unlock()
	if s.changed != nil {
		s.changed()
	}
}

// relisted applies the rules again after the inventory of the USB VM
// changed: a device given to an islet that declares now what they refuse
// comes back to the computer.
func (s *deviceRules) relisted() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.takeBack(s.usb)
}

// deviceRulesFile is the rules of the person in the folder of osixia-atoll-agent.
const deviceRulesFile = "device-rules.pb"

func openDeviceRules(files personaldir.Files, known func(string) bool) (*deviceRules, error) {
	s := &deviceRules{files: files, known: known}
	s.rules = readDeviceRules(files)
	return s, nil
}

// readDeviceRules reads the rules of the person; missing or not valid, none:
// the folder is theirs to change, and those of the policy stay.
func readDeviceRules(files personaldir.Files) *agentv1.DeviceRules {
	rules := &agentv1.DeviceRules{}
	data, err := files.Read(deviceRulesFile, 64<<10)
	if errors.Is(err, os.ErrNotExist) {
		return rules
	}
	if err == nil {
		err = strict.Unmarshal(data, rules)
	}
	if err == nil {
		err = checkDeviceRules(rules)
	}
	if err != nil {
		log.Printf("device rules of the person not read: %v", err)
		return &agentv1.DeviceRules{}
	}
	return rules
}

// reload takes the rules of the space now open, or none, and takes back the
// devices they no longer let in.
func (s *deviceRules) reload(files personaldir.Files) {
	rules := readDeviceRules(files)
	s.mu.Lock()
	s.files, s.rules = files, rules
	s.takeBack(s.usb)
	s.mu.Unlock()
	if s.changed != nil {
		s.changed()
	}
}

// ruleSet is a set of rules of the contract.
func ruleSet(r *agentv1.DeviceRuleSet) devices.Rules {
	var set devices.Rules
	for _, rule := range r.GetRules() {
		set = append(set, devices.Rule{Bus: rule.Bus, Identity: rule.Identity, Name: rule.Name, Kind: rule.Kind, Allowed: rule.Allowed})
	}
	return set
}

// checkDeviceRules bounds the rules: valid sets, few islets.
func checkDeviceRules(r *agentv1.DeviceRules) error {
	if len(r.Islets) > maxRuleIslets {
		return errors.New("Règles de périphériques invalides.")
	}
	if err := ruleSet(r.Computer).Validate(); err != nil {
		return err
	}
	for id, islet := range r.Islets {
		if id == "" || len(id) > 64 || islet == nil {
			return errors.New("Règles de périphériques invalides.")
		}
		if err := ruleSet(islet.Rules).Validate(); err != nil {
			return err
		}
	}
	return nil
}

// usbKind is the kind of a device of the USB VM, as the interface derives
// it: by its functions, a network function whatever else it has, an input
// relayed to the computer as a mouse.
func usbKind(d *agentv1.UsbDevice) string {
	interfaces := make([]devices.Interface, len(d.Interfaces))
	for i, it := range d.Interfaces {
		interfaces[i] = devices.Interface{Class: int(it.Class), Subclass: int(it.Subclass), Protocol: int(it.Protocol)}
	}
	kind, _ := devices.VMUSBKind(int(d.DeviceClass), interfaces, d.Input != agentv1.InputState_INPUT_STATE_UNSPECIFIED, d.NetworkAdapter || d.WifiAdapter)
	return devices.WithUPS(kind, d.Ups)
}

// refusal tells why the device d may not go to the islet environment: what
// Osixia Atoll does not admit, the rules of the policy then of the person,
// the USB or the camera closed to the islet; empty when it may. Called with
// s.mu held.
func (s *deviceRules) refusal(d *agentv1.UsbDevice, environment string) string {
	kind := usbKind(d)
	identity := fmt.Sprintf("usb:%04x:%04x:%s", d.VendorId, d.ProductId, d.Serial)
	given, mine := s.sides(environment)
	if reason := devices.ToIslet(given, mine, kind, devices.BusUSB, identity, d.WifiAdapter); reason != "" {
		return reason
	}
	imposed := s.imposedNow()(environment)
	switch {
	case kind == devices.KindCamera:
		// Closed on its own, whatever the USB of the islet.
		if imposed != nil && !imposed.Camera {
			return "cet îlot n’utilise pas de caméra"
		}
	case s.rules.GetIslets()[environment].GetUsbClosed() || imposed != nil && !imposed.USB:
		return "cet îlot ne reçoit pas de périphérique USB"
	}
	return ""
}

// set keeps new rules, those of islets no longer trusted left out, then
// takes back to the computer the devices they no longer let in. Called with
// s.mu held.
func (s *deviceRules) set(next *agentv1.DeviceRules, usb deviceAccessUSB) error {
	if next == nil {
		next = &agentv1.DeviceRules{}
	}
	next = proto.Clone(next).(*agentv1.DeviceRules)
	for id := range next.Islets {
		if s.known != nil && !s.known(id) {
			delete(next.Islets, id)
		}
	}
	if err := checkDeviceRules(next); err != nil {
		return err
	}
	if s.opensIslets(next) {
		return errImposedDevices
	}
	if proto.Equal(next, s.rules) {
		return nil
	}
	data, err := proto.MarshalOptions{Deterministic: true}.Marshal(next)
	if err != nil {
		return err
	}
	if err := s.files.Write(deviceRulesFile, data); errors.Is(err, personaldir.ErrClosed) {
		return err
	} else if err != nil {
		return errors.New("Le réglage n’a pas pu être enregistré.")
	}
	s.rules = next
	s.takeBack(usb)
	return nil
}

// takeBack detaches the devices given to an islet the rules refuse now: the
// relays close, with the QEMU streams, without the cooperation of the guest
// or of the interface. Called with s.mu held.
func (s *deviceRules) takeBack(usb deviceAccessUSB) {
	if usb == nil {
		return
	}
	for _, d := range usb.Agent().Devices {
		if d.Environment != "" && s.refusal(d, d.Environment) != "" {
			usb.Detach(d.BusId)
		}
	}
}

func withDeviceRules(call func(context.Context, *agentv1.Request) *agentv1.Response, usbNow func() *usbvm.Manager, s *deviceRules) func(context.Context, *agentv1.Request) *agentv1.Response {
	return enforceDeviceRules(call, usbOfTheMoment{usbNow}, s)
}

// enforceDeviceRules adds the rules of the devices to the local API, call:
// ACTION_SET_DEVICE_RULES keeps them, an attachment they refuse is refused,
// and every response gives them.
func enforceDeviceRules(call func(context.Context, *agentv1.Request) *agentv1.Response, usb deviceAccessUSB, s *deviceRules) func(context.Context, *agentv1.Request) *agentv1.Response {
	s.mu.Lock()
	s.usb = usb
	s.mu.Unlock()
	return func(ctx context.Context, req *agentv1.Request) *agentv1.Response {
		if req.Action == agentv1.Action_ACTION_USB_READ {
			return call(ctx, req)
		}
		// Held through an attachment, which the rules must not change
		// under; the other requests, some long, run without it.
		var err error
		attach := req.Action == agentv1.Action_ACTION_USB_ATTACH
		switch req.Action {
		case agentv1.Action_ACTION_SET_DEVICE_RULES:
			s.mu.Lock()
			err = s.set(req.DeviceRules, usb)
			s.mu.Unlock()
			if err == nil && s.changed != nil {
				s.changed()
			}
			req = &agentv1.Request{ProtocolVersion: req.ProtocolVersion, Action: agentv1.Action_ACTION_SNAPSHOT}
		case agentv1.Action_ACTION_USB_ATTACH:
			s.mu.Lock()
			defer s.mu.Unlock()
			for _, d := range usb.Agent().Devices {
				if d.BusId == req.Id {
					if reason := s.refusal(d, req.Environment); reason != "" {
						auditUSB(d, req.Environment, mdmjournal.DeviceRefused, rulesReason(d))
						err = errors.New("Ce périphérique n’est pas autorisé dans cet îlot : " + reason + ".")
						req = &agentv1.Request{ProtocolVersion: req.ProtocolVersion, Action: agentv1.Action_ACTION_SNAPSHOT}
					}
					break
				}
			}
		}
		response := call(ctx, req)
		if !attach {
			s.mu.Lock()
			defer s.mu.Unlock()
		}
		response.DeviceRules = s.applied()
		if err != nil {
			response.Error = err.Error()
		}
		return response
	}
}

// bluetoothRefuse is the refusal of the rules for the Bluetooth VM.
func bluetoothRefuse(s *deviceRules, open func() bool) func(address, icon string) bool {
	return func(address, icon string) bool {
		// No space open: the keyboards and mice alone, to type the secret
		// (ARCHITECTURE.md 2.1); the rest waits for the opening.
		if open != nil && !open() {
			if kind := devices.BluetoothKind(icon); kind != devices.KindKeyboard && kind != devices.KindMouse {
				return true
			}
		}
		return s.bluetoothRefusal(address, icon) != ""
	}
}

// forget revokes every active relay before the identifier may be reused.
// islets serializes this with attachment and identifier allocation.
func (s *deviceRules) forget(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.usb != nil {
		for _, d := range s.usb.Agent().Devices {
			if d.Environment == id {
				s.usb.Detach(d.BusId)
			}
		}
	}
	if _, ok := s.rules.Islets[id]; !ok {
		return nil
	}
	next := proto.Clone(s.rules).(*agentv1.DeviceRules)
	delete(next.Islets, id)
	data, err := proto.MarshalOptions{Deterministic: true}.Marshal(next)
	if err != nil {
		return err
	}
	if err := s.files.Write(deviceRulesFile, data); err != nil {
		return err
	}
	s.rules = next
	return nil
}
