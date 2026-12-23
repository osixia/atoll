package usbvm

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	usbvmv1 "github.com/osixia/atoll/agent/internal/usbvmproto/v1"
)

type waitingBluetooth struct {
	held     bool
	keyboard bool
	waiting  chan context.Context
}

func (b *waitingBluetooth) KeyboardAvailable() bool { return b.keyboard }
func (b *waitingBluetooth) SetAdapter(held bool)    { b.held = held }
func (b *waitingBluetooth) WaitAdapter(ctx context.Context) context.Context {
	b.waiting <- ctx
	<-ctx.Done()
	return ctx
}
func (*waitingBluetooth) DialAdapter() (*os.File, error) { return nil, os.ErrClosed }

func TestUSBDisconnectRevokesRelaysUntilNewInventory(t *testing.T) {
	dir := t.TempDir()
	bt := &waitingBluetooth{waiting: make(chan context.Context, 2)}
	m := &Manager{Passes: allPass, BluetoothVM: bt, Config: Config{UID: os.Getuid(), AudioSockets: filepath.Join(dir, "audio"), NetworkSockets: []string{filepath.Join(dir, "network.sock")}}}
	fakeClock(m)
	defer m.detachAll()
	devices := []*usbvmv1.Device{
		{BusId: "1-1", Interfaces: []*usbvmv1.Interface{{Class: 2, Subclass: 6}}},
		{BusId: "1-2", Interfaces: []*usbvmv1.Interface{{Class: 0xe0, Subclass: 1, Protocol: 1}}},
		{BusId: "1-3", Playback: true},
	}
	m.set(true, devices)
	if len(m.networkLinks) != 0 {
		t.Fatal("relay without network VM")
	}
	m.SetNetworkReady(true)
	link := m.networkLinks["1-1"]
	if link == nil || !bt.held || len(m.audio) != 1 {
		t.Fatal("missing relay")
	}
	m.SetNetworkReady(true)
	if link != m.networkLinks["1-1"] {
		t.Fatal("duplicate notification restarted relay")
	}
	m.SetNetworkReady(false)
	if len(m.networkLinks) != 0 || !bt.held {
		t.Fatal("network stop affected the wrong relays")
	}
	m.SetNetworkReady(true)
	var waiting context.Context
	select {
	case waiting = <-bt.waiting:
	case <-time.After(time.Second):
		t.Fatal("Bluetooth relay did not start")
	}
	m.set(false, nil)
	if waiting.Err() == nil || bt.held || len(m.networkLinks)+len(m.adapters)+len(m.audio) != 0 {
		t.Fatal("relay survived USB loss")
	}
	m.SetNetworkReady(false)
	m.SetNetworkReady(true)
	if len(m.networkLinks) != 0 {
		t.Fatal("stale USB inventory reused")
	}
	m.set(true, devices)
	if !bt.held || len(m.networkLinks) != 1 || len(m.audio) != 1 {
		t.Fatal("relays did not resume")
	}
}
