package main

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/osixia/atoll/contracts/devices"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"github.com/osixia/atoll/contracts/policy"
)

// osixia-atoll-agent refuses an attachment the rules of the person refuse, and
// takes back the devices new rules no longer let in; the rules come back
// after a restart.
func TestDeviceRulesDecideAttachment(t *testing.T) {
	path := filepath.Join(t.TempDir(), "device-rules.pb")
	known := func(id string) bool { return id == "debian" || id == "ubuntu" }
	s, err := openDeviceRules(testFiles(t, path), known)
	if err != nil {
		t.Fatal(err)
	}
	storage := &agentv1.UsbDevice{BusId: "1-2", VendorId: 0x0781, ProductId: 0x5581, Serial: "A1", Environment: "debian", Interfaces: []*agentv1.UsbInterface{{Class: 0x08}}}
	keyboard := &agentv1.UsbDevice{BusId: "1-3", Interfaces: []*agentv1.UsbInterface{{Class: 0x03, Protocol: 1}}}
	network := &agentv1.UsbDevice{BusId: "1-4", Interfaces: []*agentv1.UsbInterface{{Class: 0x02}}}
	usb := &accessUSBFixture{state: &agentv1.UsbVm{Connected: true, Devices: []*agentv1.UsbDevice{storage, keyboard, network}}}
	attached := 0
	call := enforceDeviceRules(func(_ context.Context, req *agentv1.Request) *agentv1.Response {
		if req.Action == agentv1.Action_ACTION_USB_ATTACH {
			attached++
		}
		return &agentv1.Response{}
	}, usb, s)
	ctx := context.Background()
	attach := func(id, environment string) *agentv1.Response {
		return call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_USB_ATTACH, Id: id, Environment: environment})
	}
	if r := attach("1-2", "ubuntu"); r.Error != "" || attached != 1 {
		t.Fatalf("storage without rules refused: %q", r.Error)
	}
	for _, id := range []string{"1-3", "1-4"} {
		if r := attach(id, "ubuntu"); r.Error == "" {
			t.Fatalf("%s given to an islet", id)
		}
	}
	// Storage turned off for the computer: the one given is taken back.
	off := &agentv1.DeviceRules{Computer: &agentv1.DeviceRuleSet{Rules: []*agentv1.DeviceRule{{Bus: "usb", Kind: "storage"}}}, Islets: map[string]*agentv1.IsletDeviceRules{"retired": {UsbClosed: true}}}
	r := call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_SET_DEVICE_RULES, DeviceRules: off})
	if r.Error != "" || len(usb.detached) != 1 || usb.detached[0] != "1-2" || r.DeviceRules.Islets["retired"] != nil {
		t.Fatalf("rules: %q, detached %v, %v", r.Error, usb.detached, r.DeviceRules)
	}
	if r := attach("1-2", "ubuntu"); r.Error == "" || attached != 1 {
		t.Fatal("storage attached while turned off")
	}
	// USB closed to one islet only, and a model blocked.
	closed := &agentv1.DeviceRules{Islets: map[string]*agentv1.IsletDeviceRules{"debian": {UsbClosed: true}}}
	call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_SET_DEVICE_RULES, DeviceRules: closed})
	if attach("1-2", "debian").Error == "" || attach("1-2", "ubuntu").Error != "" {
		t.Fatal("USB closed to debian only")
	}
	deny := &agentv1.DeviceRules{Computer: &agentv1.DeviceRuleSet{Rules: []*agentv1.DeviceRule{{Bus: "usb", Identity: "usb:0781:5581:"}}}}
	call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_SET_DEVICE_RULES, DeviceRules: deny})
	if attach("1-2", "ubuntu").Error == "" {
		t.Fatal("model blocked attached")
	}
	if r := call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_SET_DEVICE_RULES, DeviceRules: &agentv1.DeviceRules{Computer: &agentv1.DeviceRuleSet{Rules: []*agentv1.DeviceRule{{Bus: "usb", Kind: "network"}}}}}); r.Error == "" {
		t.Fatal("invalid rules kept")
	}
	again, err := openDeviceRules(testFiles(t, path), known)
	if err != nil || len(again.rules.GetComputer().GetRules()) != 1 {
		t.Fatalf("rules after a restart: %v %v", again.rules, err)
	}
}

// What the policy imposes on an islet bounds its devices: a closed bus or
// a kind turned off refuses the attachment and takes back what was given;
// the response shows the islet so, even without rules of the person; rules
// of the person that would open it are refused.
func TestIsletDevicesImposed(t *testing.T) {
	s, err := openDeviceRules(testFiles(t, filepath.Join(t.TempDir(), "device-rules.pb")), func(id string) bool { return id == "debian" || id == "ubuntu" })
	if err != nil {
		t.Fatal(err)
	}
	storage := &agentv1.UsbDevice{BusId: "1-2", VendorId: 0x0781, ProductId: 0x5581, Serial: "A1", Environment: "debian", Interfaces: []*agentv1.UsbInterface{{Class: 0x08}}}
	usb := &accessUSBFixture{state: &agentv1.UsbVm{Connected: true, Devices: []*agentv1.UsbDevice{storage}}}
	call := enforceDeviceRules(func(context.Context, *agentv1.Request) *agentv1.Response { return &agentv1.Response{} }, usb, s)
	imposed := map[string]*policy.IsletDevices{}
	s.isletsGiven = func() func(id string) *policy.IsletDevices {
		return func(id string) *policy.IsletDevices { return imposed[id] }
	}
	s.islets = func() []string { return []string{"debian", "ubuntu"} }
	ctx := context.Background()
	attach := func(environment string) string {
		return call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_USB_ATTACH, Id: "1-2", Environment: environment}).Error
	}
	imposed["debian"] = &policy.IsletDevices{USB: true, Bluetooth: true, Camera: true, Rules: devices.Rules{{Bus: "usb", Kind: "storage"}}}
	s.recheck()
	if len(usb.detached) != 1 || attach("debian") == "" || attach("ubuntu") != "" {
		t.Fatalf("kind turned off for debian: detached %v", usb.detached)
	}
	imposed["debian"] = &policy.IsletDevices{Bluetooth: true, Camera: true}
	r := call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_SNAPSHOT})
	if islet := r.DeviceRules.Islets["debian"]; islet == nil || !islet.UsbClosed || islet.BluetoothClosed || r.DeviceRules.Islets["ubuntu"] != nil {
		t.Fatalf("shown %v", r.DeviceRules.Islets)
	}
	if attach("debian") == "" {
		t.Fatal("USB closed by the policy attached")
	}
	open := &agentv1.DeviceRules{Islets: map[string]*agentv1.IsletDeviceRules{"debian": {}}}
	if call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_SET_DEVICE_RULES, DeviceRules: open}).Error == "" {
		t.Fatal("rules opening what the policy closes kept")
	}
	if r := call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_SET_DEVICE_RULES, DeviceRules: r.DeviceRules}); r.Error != "" {
		t.Fatalf("the rules shown sent back refused: %v", r.Error)
	}
}

// The kind a device was shown as is kept with its rule, bounded, and never
// decides; rules kept without it stay valid.
func TestDeviceRulesKeepTheKind(t *testing.T) {
	path := filepath.Join(t.TempDir(), "device-rules.pb")
	s, err := openDeviceRules(testFiles(t, path), nil)
	if err != nil {
		t.Fatal(err)
	}
	deny := func(kind string) *agentv1.DeviceRules {
		return &agentv1.DeviceRules{Computer: &agentv1.DeviceRuleSet{Rules: []*agentv1.DeviceRule{{Bus: "usb", Identity: "usb:0781:5581:A1", Name: "Rouge", Kind: kind}}}}
	}
	if s.set(deny("fantaisie"), nil) == nil {
		t.Fatal("unknown kind kept")
	}
	storage := &agentv1.UsbDevice{VendorId: 0x0781, ProductId: 0x5581, Serial: "A1", Interfaces: []*agentv1.UsbInterface{{Class: 0x08}}}
	for _, kind := range []string{"", devices.KindStorage, devices.KindSecurityKey} {
		if err := s.set(deny(kind), nil); err != nil {
			t.Fatal(kind, err)
		}
		again, err := openDeviceRules(testFiles(t, path), nil)
		if err != nil || again.applied().Computer.Rules[0].Kind != kind {
			t.Fatalf("%q after a restart: %v %v", kind, again.rules, err)
		}
		if again.refusal(storage, "debian") == "" {
			t.Fatalf("%q: device blocked let in", kind)
		}
	}
	// A key shown as such is still of the kind of its functions.
	if s.set(&agentv1.DeviceRules{Computer: &agentv1.DeviceRuleSet{Rules: []*agentv1.DeviceRule{{Bus: "usb", Kind: "other"}}}}, nil) != nil ||
		s.refusal(&agentv1.UsbDevice{SecurityKey: true, Interfaces: []*agentv1.UsbInterface{{Class: 0x03}}}, "debian") == "" {
		t.Fatal("a security key passes the kind turned off")
	}
}

// A device given to an islet is judged again when the inventory changes: one
// that declares now a function its islet may not receive comes back.
func TestDevicesGivenJudgedAgain(t *testing.T) {
	stick := &agentv1.UsbDevice{BusId: "1-2", Environment: "debian", Interfaces: []*agentv1.UsbInterface{{Class: 0x08}}}
	other := &agentv1.UsbDevice{BusId: "1-3", Environment: "debian", Interfaces: []*agentv1.UsbInterface{{Class: 0x08}}}
	usb := &accessUSBFixture{state: &agentv1.UsbVm{Connected: true, Devices: []*agentv1.UsbDevice{stick, other}}}
	s, err := openDeviceRules(testFiles(t, filepath.Join(t.TempDir(), "device-rules.pb")), func(string) bool { return true })
	if err != nil {
		t.Fatal(err)
	}
	s.usb = usb
	s.relisted()
	if len(usb.detached) != 0 {
		t.Fatalf("sticks taken back: %v", usb.detached)
	}
	// A configuration none of whose functions is known.
	stick.Interfaces = append(stick.Interfaces, &agentv1.UsbInterface{})
	s.relisted()
	if len(usb.detached) != 1 || usb.detached[0] != "1-2" {
		t.Fatalf("taken back: %v", usb.detached)
	}
}

// A device Osixia Atoll does not recognize, a braille display, goes to the
// islets the policy lets it in alone, never by a rule of the person, and
// comes back once the policy no longer does.
func TestUnknownDeviceLetIn(t *testing.T) {
	display := &agentv1.UsbDevice{BusId: "1-3", VendorId: 0x1234, ProductId: 0x9abc, Interfaces: []*agentv1.UsbInterface{{Class: 0xff}, {}}}
	usb := &accessUSBFixture{state: &agentv1.UsbVm{Connected: true, Devices: []*agentv1.UsbDevice{display}}}
	s, err := openDeviceRules(testFiles(t, filepath.Join(t.TempDir(), "device-rules.pb")), func(string) bool { return true })
	if err != nil {
		t.Fatal(err)
	}
	s.usb = usb
	model := devices.Rules{{Bus: "usb", Identity: "usb:1234:9abc:", Allowed: true}}
	var every devices.Rules
	islets := map[string]*policy.IsletDevices{}
	s.given = func() devices.Rules { return every }
	s.isletsGiven = func() func(string) *policy.IsletDevices {
		return func(id string) *policy.IsletDevices { return islets[id] }
	}
	mine := &agentv1.DeviceRuleSet{Rules: []*agentv1.DeviceRule{{Bus: "usb", Identity: "usb:1234:9abc:", Allowed: true}}}
	if err := s.set(&agentv1.DeviceRules{Computer: mine}, usb); err != nil || s.refusal(display, "debian") == "" {
		t.Fatalf("let in by the person: %v", err)
	}
	islets["debian"] = &policy.IsletDevices{USB: true, Bluetooth: true, Camera: true, Rules: model}
	if s.refusal(display, "debian") != "" || s.refusal(display, "ubuntu") == "" {
		t.Fatal("let in one islet")
	}
	delete(islets, "debian")
	every = model
	if s.refusal(display, "debian") != "" || s.refusal(display, "ubuntu") != "" {
		t.Fatal("let in every islet")
	}
	network := &agentv1.UsbDevice{VendorId: 0x1234, ProductId: 0x9abc, NetworkAdapter: true, Interfaces: display.Interfaces}
	if s.refusal(network, "debian") == "" {
		t.Fatal("a network adapter let in")
	}
	display.Environment = "debian"
	s.recheck()
	if len(usb.detached) != 0 {
		t.Fatal("taken back while let in")
	}
	every = nil
	s.recheck()
	if len(usb.detached) != 1 {
		t.Fatal("kept once no longer let in")
	}
}

// The camera of an islet and its USB close apart, by the person as by the
// policy; closed, the camera is taken back.
func TestCameraApartFromUSB(t *testing.T) {
	camera := &agentv1.UsbDevice{BusId: "1-4", VendorId: 0x1234, ProductId: 0x0001, Environment: "debian", Interfaces: []*agentv1.UsbInterface{{Class: 0x0e, Subclass: 1}}}
	stick := &agentv1.UsbDevice{BusId: "1-5", VendorId: 0x1234, ProductId: 0x0002, Interfaces: []*agentv1.UsbInterface{{Class: 8}}}
	usb := &accessUSBFixture{state: &agentv1.UsbVm{Connected: true, Devices: []*agentv1.UsbDevice{camera, stick}}}
	s, err := openDeviceRules(testFiles(t, filepath.Join(t.TempDir(), "device-rules.pb")), func(string) bool { return true })
	if err != nil {
		t.Fatal(err)
	}
	s.usb = usb
	var imposed *policy.IsletDevices
	s.isletsGiven = func() func(string) *policy.IsletDevices {
		return func(string) *policy.IsletDevices { return imposed }
	}
	check := func(name string, cameraIn, stickIn bool) {
		t.Helper()
		if got := s.refusal(camera, "debian") == ""; got != cameraIn {
			t.Errorf("%s: camera let in %v", name, got)
		}
		if got := s.refusal(stick, "debian") == ""; got != stickIn {
			t.Errorf("%s: stick let in %v", name, got)
		}
	}
	rules := func(islet *agentv1.IsletDeviceRules) {
		t.Helper()
		if err := s.set(&agentv1.DeviceRules{Islets: map[string]*agentv1.IsletDeviceRules{"debian": islet}}, usb); err != nil {
			t.Fatal(err)
		}
	}
	rules(&agentv1.IsletDeviceRules{UsbClosed: true})
	check("USB closed by the person", true, false)
	if len(usb.detached) != 0 {
		t.Fatalf("camera taken back with the USB: %v", usb.detached)
	}
	rules(&agentv1.IsletDeviceRules{Rules: &agentv1.DeviceRuleSet{Rules: []*agentv1.DeviceRule{{Bus: "usb", Kind: "camera"}}}})
	check("camera closed by the person", false, true)
	if len(usb.detached) != 1 || usb.detached[0] != "1-4" {
		t.Fatalf("camera kept: %v", usb.detached)
	}
	rules(&agentv1.IsletDeviceRules{})
	imposed = &policy.IsletDevices{Bluetooth: true, Camera: true}
	check("USB closed by the policy", true, false)
	imposed = &policy.IsletDevices{USB: true, Bluetooth: true}
	check("camera closed by the policy", false, true)
	imposed = &policy.IsletDevices{Bluetooth: true}
	check("both closed by the policy", false, false)
}
