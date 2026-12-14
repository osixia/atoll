package main

import (
	"context"
	"testing"

	"github.com/osixia/atoll/agent/internal/btvm"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
)

// The computer locked, osixia-atoll-agent refuses every Bluetooth intention but
// stopping, whatever the interface asks (ARCHITECTURE.md 11.1.3).
func TestBluetoothRefusedWhileLocked(t *testing.T) {
	locked := true
	call := withBluetooth(func(context.Context, *agentv1.Request) *agentv1.Response {
		return &agentv1.Response{}
	}, func() *btvm.Manager { return nil }, nil, func() bool { return locked })
	for _, r := range []*agentv1.Request{
		{Action: agentv1.Action_ACTION_BLUETOOTH_SCAN, Enabled: true},
		{Action: agentv1.Action_ACTION_BLUETOOTH_PAIR, Id: "AA:BB:CC:DD:EE:FF"},
		{Action: agentv1.Action_ACTION_BLUETOOTH_CONNECT, Id: "AA:BB:CC:DD:EE:FF"},
		{Action: agentv1.Action_ACTION_BLUETOOTH_CONFIRM, Id: "AA:BB:CC:DD:EE:FF", Enabled: true},
		{Action: agentv1.Action_ACTION_BLUETOOTH_KEYBOARD, Id: "AA:BB:CC:DD:EE:FF", Enabled: true},
		{Action: agentv1.Action_ACTION_BLUETOOTH_FORGET, Id: "AA:BB:CC:DD:EE:FF"},
		{Action: agentv1.Action_ACTION_BLUETOOTH_SET_ENABLED, Enabled: true},
	} {
		if got := call(context.Background(), r).GetError(); got != errBluetoothLocked.Error() {
			t.Fatalf("%s while locked: %q", r.Action, got)
		}
	}
	// Stopping goes on to the VM, absent here.
	for _, r := range []*agentv1.Request{
		{Action: agentv1.Action_ACTION_BLUETOOTH_SCAN},
		{Action: agentv1.Action_ACTION_BLUETOOTH_SET_ENABLED},
	} {
		if got := call(context.Background(), r).GetError(); got == errBluetoothLocked.Error() {
			t.Fatalf("%s refused while locked", r.Action)
		}
	}
	locked = false
	if got := call(context.Background(), &agentv1.Request{Action: agentv1.Action_ACTION_BLUETOOTH_SCAN, Enabled: true}).GetError(); got == errBluetoothLocked.Error() {
		t.Fatal("refused once unlocked")
	}
}
