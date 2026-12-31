package main

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/osixia/atoll/agent/internal/btvm"
	btvmv1 "github.com/osixia/atoll/agent/internal/btvmproto/v1"
	"github.com/osixia/atoll/contracts/devices"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
)

// The rules of the devices, the person's within the policy's, decide the
// pairing and the connection of a Bluetooth device, by the kind its class
// declares.
func TestBluetoothRules(t *testing.T) {
	s, err := openDeviceRules(testFiles(t, filepath.Join(t.TempDir(), "device-rules.pb")), nil)
	if err != nil {
		t.Fatal(err)
	}
	var given devices.Rules
	s.given = func() devices.Rules { return given }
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
	call := enforceDeviceRules(func(context.Context, *agentv1.Request) *agentv1.Response { return &agentv1.Response{} }, nil, s)
	set := func(rules ...*agentv1.DeviceRule) string {
		return call(context.Background(), &agentv1.Request{Action: agentv1.Action_ACTION_SET_DEVICE_RULES, DeviceRules: &agentv1.DeviceRules{Computer: &agentv1.DeviceRuleSet{Rules: rules}}}).Error
	}
	if e := set(&agentv1.DeviceRule{Bus: "bluetooth", Kind: "phone"}); e != "" || pair("AA:BB:CC:DD:EE:01") == nil || pair("AA:BB:CC:DD:EE:02") != nil {
		t.Fatalf("phones blocked by the person: %q", e)
	}
	// The policy's stay, whatever the person lets in.
	given = devices.Rules{{Bus: devices.BusBluetooth, Kind: devices.KindPhone}}
	if e := set(&agentv1.DeviceRule{Bus: "bluetooth", Identity: "bluetooth:AA:BB:CC:DD:EE:01", Allowed: true}); e != "" || pair("AA:BB:CC:DD:EE:01") == nil {
		t.Fatalf("phone the policy blocks let in: %q", e)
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
