package agentclient

import (
	"context"

	"github.com/osixia/atoll/contracts/agentipc"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"google.golang.org/protobuf/proto"
)

// BluetoothVM returns a copy of the Bluetooth of the Bluetooth system VM
// (ARCHITECTURE.md 11.6.4), nil while the host keeps BlueZ or the agent is
// unavailable: the interface then drives BlueZ of the host itself.
func (c *Client) BluetoothVM() *agentv1.BluetoothVm {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.state.Available || c.bluetoothVM == nil {
		return nil
	}
	return proto.Clone(c.bluetoothVM).(*agentv1.BluetoothVm)
}

// SetBluetoothEnabled turns the Bluetooth on or off: its VM starts or stops.
func (c *Client) SetBluetoothEnabled(ctx context.Context, on bool) error {
	return c.call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_BLUETOOTH_SET_ENABLED, Enabled: on})
}

// ScanBluetooth searches for the devices in range for a while.
func (c *Client) ScanBluetooth(ctx context.Context) error {
	return c.call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_BLUETOOTH_SCAN, Enabled: true})
}

// PairBluetooth pairs, trusts and connects the device of address. Up to a
// minute, while the person types on a keyboard the code it asks for: aside
// from the calls in order, so that the polling goes on and shows the code
// meanwhile (ARCHITECTURE.md 11.6.4); its own response publishes nothing.
func (c *Client) PairBluetooth(ctx context.Context, address string) error {
	ipc := c.IPC
	if ipc == nil {
		ipc = agentipc.Client{}
	}
	_, err := ipc.Call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_BLUETOOTH_PAIR, Id: address})
	return err
}

// SetBluetoothConnected connects or disconnects the device of address.
func (c *Client) SetBluetoothConnected(ctx context.Context, address string, connected bool) error {
	return c.call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_BLUETOOTH_CONNECT, Id: address, Enabled: connected})
}

// ConfirmBluetooth answers whether the code the device of address shows
// while it pairs is the same; aside from the calls in order, as the pairing
// that waits for it holds them.
func (c *Client) ConfirmBluetooth(ctx context.Context, address string, same bool) error {
	ipc := c.IPC
	if ipc == nil {
		ipc = agentipc.Client{}
	}
	_, err := ipc.Call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_BLUETOOTH_CONFIRM, Id: address, Enabled: same})
	return err
}

// ForgetBluetooth forgets the pairing of the device of address.
func (c *Client) ForgetBluetooth(ctx context.Context, address string) error {
	return c.call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_BLUETOOTH_FORGET, Id: address})
}
