package main

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/osixia/atoll/agent/internal/btvm"
	btvmv1 "github.com/osixia/atoll/agent/internal/btvmproto/v1"
	"github.com/osixia/atoll/contracts/devices"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"github.com/osixia/atoll/contracts/policy"
)

// The rules of the devices, the person's within the policy's, decide the
// pairing and the connection of a Bluetooth device, by the kind its class
// declares.
func TestBluetoothRules(t *testing.T) {
	s, err := openDeviceRules(testFiles(t, filepath.Join(t.TempDir(), "device-rules.pb")), nil)
	if err != nil {
		t.Fatal(err)
	}
	var given *policy.Setting[devices.Rules]
	s.given = func() *policy.Setting[devices.Rules] { return given }
	state := btvm.State{Ready: true, Status: &btvmv1.Status{Devices: []*btvmv1.Device{{Address: "AA:BB:CC:DD:EE:01", Icon: "phone"}, {Address: "AA:BB:CC:DD:EE:02", Icon: "audio-headset"}}}}
	pair := func(address string) error {
		return refusedIn(state, &agentv1.Request{Action: agentv1.Action_ACTION_BLUETOOTH_PAIR, Id: address}, s.bluetoothRefusal)
	}
	if pair("AA:BB:CC:DD:EE:01") != nil || pair("AA:BB:CC:DD:EE:02") != nil {
		t.Fatal("refused without rules")
	}
	if pair("AA:BB:CC:DD:EE:09") == nil {
		t.Fatal("device the VM does not see paired")
	}
	// Proposed, the policy's apply until the person chooses hers.
	phones := devices.Rules{Off: []string{"bluetooth/phone"}}
	given = &policy.Setting[devices.Rules]{Value: phones}
	if pair("AA:BB:CC:DD:EE:01") == nil || pair("AA:BB:CC:DD:EE:02") != nil {
		t.Fatal("proposed rules not applied")
	}
	call := enforceDeviceRules(func(context.Context, *agentv1.Request) *agentv1.Response { return &agentv1.Response{} }, nil, s)
	set := func(r *agentv1.DeviceRules) *agentv1.Response {
		return call(context.Background(), &agentv1.Request{Action: agentv1.Action_ACTION_SET_DEVICE_RULES, DeviceRules: r})
	}
	if r := set(&agentv1.DeviceRules{}); r.Error != "" || pair("AA:BB:CC:DD:EE:01") != nil {
		t.Fatalf("chosen rules: %q", r.Error)
	}
	// Imposed, a floor: the person's rules only harden it.
	given.Imposed = true
	r := call(context.Background(), &agentv1.Request{Action: agentv1.Action_ACTION_SNAPSHOT})
	if len(r.DeviceRules.Computer.Off) != 1 || pair("AA:BB:CC:DD:EE:01") == nil {
		t.Fatalf("imposed rules not applied: %v", r.DeviceRules)
	}
	if set(&agentv1.DeviceRules{}).Error == "" {
		t.Fatal("rules looser than the policy kept")
	}
	if r := set(&agentv1.DeviceRules{Computer: &agentv1.DeviceRuleSet{Off: []string{"bluetooth/phone", "bluetooth/computer"}}}); r.Error != "" {
		t.Fatalf("hardened rules refused: %q", r.Error)
	}
	connect := &agentv1.Request{Action: agentv1.Action_ACTION_BLUETOOTH_CONNECT, Id: "AA:BB:CC:DD:EE:01", Enabled: true}
	if refusedIn(state, connect, s.bluetoothRefusal) == nil {
		t.Fatal("refused device connected")
	}
	connect.Enabled = false
	if refusedIn(state, connect, s.bluetoothRefusal) != nil {
		t.Fatal("refused device not disconnected")
	}
}

// No space open, the keyboards and mice alone; open, the rules decide.
func TestBluetoothBeforeTheOpening(t *testing.T) {
	s, err := openDeviceRules(testFiles(t, filepath.Join(t.TempDir(), "device-rules.pb")), nil)
	if err != nil {
		t.Fatal(err)
	}
	open := false
	refuse := bluetoothRefuse(s, func() bool { return open })
	if refuse("AA:BB:CC:DD:EE:01", "input-keyboard") || refuse("AA:BB:CC:DD:EE:02", "input-mouse") {
		t.Fatal("keyboard or mouse refused before the opening")
	}
	if !refuse("AA:BB:CC:DD:EE:03", "audio-headset") || !refuse("AA:BB:CC:DD:EE:04", "") {
		t.Fatal("headset or unknown let through before the opening")
	}
	open = true
	if refuse("AA:BB:CC:DD:EE:03", "audio-headset") {
		t.Fatal("headset refused once open")
	}
}
