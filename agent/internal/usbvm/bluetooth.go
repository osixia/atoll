package usbvm

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"sync/atomic"
	"time"

	usbvmv1 "github.com/osixia/atoll/agent/internal/usbvmproto/v1"
	"github.com/osixia/atoll/contracts/frame"
)

// vhci creates the virtual Bluetooth adapters of the host, where the HCI
// packets of the adapters of the VM go (drivers/bluetooth/hci_vhci.c).
const vhci = "/dev/vhci"

// BluetoothDriver takes the adapters held by the USB VM. SetAdapter is
// called under the USB lock and must not wait. WaitAdapter waits for the
// VM to be ready and returns a context revoked when the relay must end.
type BluetoothDriver interface {
	SetAdapter(bool)
	WaitAdapter(context.Context) context.Context
	DialAdapter() (*os.File, error)
	KeyboardAvailable() bool
}

// The VM loads the firmware of an adapter before it holds it: startWait
// bounds the wait. A stream that ends is opened again after
// bluetoothRetry.
const (
	startWait      = 20 * time.Second
	bluetoothRetry = time.Second
)

// IsBluetoothAdapter tells whether d declares itself a Bluetooth adapter,
// all of its functions Bluetooth controllers.
func IsBluetoothAdapter(d *usbvmv1.Device) bool {
	for _, i := range d.Interfaces {
		if i.Class != 0xe0 || i.Subclass != 1 || i.Protocol != 1 {
			return false
		}
	}
	return len(d.Interfaces) > 0
}

// syncBluetooth holds for the host the Bluetooth adapters of the VM present
// when osixia-atoll-agent starts, the one built into the computer, and lets go
// those that left (ARCHITECTURE.md 10.4, 11.6.1). An adapter plugged in
// later is not used: it would get the keys of the paired devices from the
// host by copying the address of the computer's. The caller holds m.mu.
func (m *Manager) syncBluetooth() {
	wanted := map[string]bool{}
	passes := m.passes().Adapter
	for _, d := range m.devices {
		if !passes || !IsBluetoothAdapter(d) {
			continue
		}
		if m.boot[d.BusId] == identity(d) {
			wanted[d.BusId] = true
			delete(m.notHeld, d.BusId)
			continue
		}
		// Why it is not held, once: absent from the devices present when
		// osixia-atoll-agent started, or present then with another identity. Its
		// make and model only; never its serial number.
		reason := "absent when osixia-atoll-agent started"
		if boot, ok := m.boot[d.BusId]; ok {
			reason = "another identity than when osixia-atoll-agent started (" + model(boot) + " then)"
		}
		reason = fmt.Sprintf("%04x:%04x not held: %s", d.VendorId, d.ProductId, reason)
		if m.notHeld[d.BusId] != reason {
			if m.notHeld == nil {
				m.notHeld = map[string]string{}
			}
			m.notHeld[d.BusId] = reason
			log.Printf("usbvm: Bluetooth %s %s", d.BusId, reason)
		}
	}
	for busID, stop := range m.adapters {
		if !wanted[busID] {
			stop()
			delete(m.adapters, busID)
		}
	}
	for busID := range wanted {
		if m.adapters[busID] != nil {
			continue
		}
		ctx, stop := context.WithCancel(context.Background())
		if m.adapters == nil {
			m.adapters = map[string]context.CancelFunc{}
		}
		m.adapters[busID] = stop
		go m.holdAdapter(ctx, busID, m.BluetoothVM)
	}
	m.tellAdapterLocked(false)
}

// tellAdapterLocked tells the driver whether an adapter is held, when
// it changed or always. The caller holds m.mu.
func (m *Manager) tellAdapterLocked(always bool) {
	held := len(m.adapters) > 0
	if held == m.adapterHeld && !always {
		return
	}
	m.adapterHeld = held
	if m.BluetoothVM != nil {
		m.BluetoothVM.SetAdapter(held)
	}
}

// BluetoothAdapterHeld tells whether the VM holds a Bluetooth adapter for
// the host.
func (m *Manager) BluetoothAdapterHeld() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.adapters) > 0
}

// holdAdapter keeps the adapter busID of the VM a Bluetooth adapter of the
// host until ctx ends, holding it again when its stream fails, after a
// restart of the VM for instance.
func (m *Manager) holdAdapter(ctx context.Context, busID string, driver BluetoothDriver) {
	failed := ""
	for ctx.Err() == nil {
		// Wait before asking the USB VM to take the radio. Keep the
		// original driver throughout a relay, even during a handover.
		live := ctx
		if driver != nil {
			live = driver.WaitAdapter(ctx)
			if ctx.Err() != nil {
				return
			}
		}
		err := m.relayAdapter(ctx, live, busID, driver)
		if err != nil && ctx.Err() == nil && live.Err() == nil && err.Error() != failed {
			log.Printf("usbvm: Bluetooth %s: %v", busID, err)
			failed = err.Error()
		}
		select {
		case <-ctx.Done():
		case <-live.Done():
		case <-time.After(bluetoothRetry):
		}
	}
}

// relayAdapter asks the USB VM for the adapter, then checks and relays
// HCI packets until either side ends or access is revoked.
func (m *Manager) relayAdapter(ctx, live context.Context, busID string, driver BluetoothDriver) error {
	if driver != nil {
		var cancel context.CancelFunc
		ctx, cancel = context.WithCancel(ctx)
		defer cancel()
		stop := context.AfterFunc(live, cancel)
		defer stop()
		if live.Err() != nil {
			return live.Err()
		}
	}
	vm, err := m.dial(busID, &usbvmv1.HostRequest{Body: &usbvmv1.HostRequest_Bluetooth{Bluetooth: &usbvmv1.Bluetooth{BusId: busID}}})
	if err != nil {
		return err
	}
	defer vm.Close()
	stop := context.AfterFunc(ctx, func() { vm.Close() })
	defer stop()
	_ = vm.SetReadDeadline(time.Now().Add(startWait))
	var started usbvmv1.BluetoothStarted
	if err := frame.Read(vm, &started, MaxFrame, nil); err != nil {
		return err
	}
	if !started.Started {
		return errors.New("not held")
	}
	_ = vm.SetReadDeadline(time.Time{})
	if err := ctx.Err(); err != nil {
		return err
	}
	host, next, err := bluetoothHost(busID, driver)
	if err != nil {
		return err
	}
	defer host.Close()
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := live.Err(); err != nil {
		return err
	}
	stopHost := context.AfterFunc(ctx, func() { host.Close() })
	defer stopHost()
	done := make(chan error, 2)
	var traffic hciTraffic
	stopTraffic := traffic.watch(busID)
	defer stopTraffic()
	go func() {
		// Each packet of the side that drives the adapter, its type byte
		// first: a command, or data for a device.
		for {
			packet, err := next()
			if err == nil {
				traffic.sent(packet)
				_, err = vm.Write(packet)
			}
			if err != nil {
				done <- err
				return
			}
		}
	}()
	go func() {
		// The VM sends events and data only, each written as one packet.
		r := bufio.NewReader(vm)
		for {
			packet, err := ReadH4(r, H4ACL, H4SCO, H4Event, H4ISO)
			if err == nil {
				traffic.received(packet)
				_, err = host.Write(packet)
			}
			if err != nil {
				done <- err
				return
			}
		}
	}()
	err = <-done
	log.Printf("usbvm: Bluetooth %s let go", busID)
	return err
}

// releaseAdapters lets go the adapters of the VM, when osixia-atoll-agent stops.
// The caller holds m.mu.
func (m *Manager) releaseAdapters() {
	for busID, stop := range m.adapters {
		stop()
		delete(m.adapters, busID)
	}
	m.tellAdapterLocked(false)
}

// bluetoothHost opens the side that drives the adapter, and gives how to
// read its packets: the Bluetooth VM when there is one (BluetoothVM), whose
// packets are checked one by one, as it is not trusted (ARCHITECTURE.md
// 11.6.4); otherwise a virtual adapter of the host, whose kernel gives one
// packet per read.
func bluetoothHost(busID string, driver BluetoothDriver) (io.ReadWriteCloser, func() ([]byte, error), error) {
	if driver != nil {
		vm, err := driver.DialAdapter()
		if err != nil {
			return nil, nil, err
		}
		log.Printf("usbvm: Bluetooth %s held for the Bluetooth VM", busID)
		r := bufio.NewReader(vm)
		return vm, func() ([]byte, error) { return ReadH4(r, H4Command, H4ACL, H4SCO, H4ISO) }, nil
	}
	host, err := os.OpenFile(vhci, os.O_RDWR, 0)
	if err != nil {
		return nil, nil, err
	}
	// A primary adapter; the kernel answers with its index.
	if _, err := host.Write([]byte{0xff, 0x00}); err != nil {
		host.Close()
		return nil, nil, err
	}
	created := make([]byte, 4)
	if n, err := host.Read(created); err != nil || n != 4 || created[0] != 0xff {
		host.Close()
		return nil, nil, fmt.Errorf("virtual adapter: %v", err)
	}
	log.Printf("usbvm: Bluetooth %s held as hci%d", busID, uint16(created[2])|uint16(created[3])<<8)
	b := make([]byte, 1+4+0xffff)
	return host, func() ([]byte, error) {
		n, err := host.Read(b)
		return b[:n], err
	}, nil
}

// hciTraffic counts the data of an adapter, told on the journal every
// trafficPeriod while devices exchange data through it: whether the sound
// of a speaker leaves for the adapter, and the adapter says it sent it
// (Number Of Completed Packets). Counts only, never the data.
type hciTraffic struct {
	aclOut, aclOutBytes, aclIn, completed atomic.Int64
}

const trafficPeriod = time.Minute

func (t *hciTraffic) sent(p []byte) {
	if len(p) > 0 && p[0] == H4ACL {
		t.aclOut.Add(1)
		t.aclOutBytes.Add(int64(len(p)))
	}
}

func (t *hciTraffic) received(p []byte) {
	switch {
	case len(p) > 0 && p[0] == H4ACL:
		t.aclIn.Add(1)
	case len(p) > 1 && p[0] == H4Event && p[1] == 0x13:
		t.completed.Add(1)
	}
}

func (t *hciTraffic) watch(busID string) func() {
	stop := make(chan struct{})
	go func() {
		var out int64
		for {
			select {
			case <-stop:
				return
			case <-time.After(trafficPeriod):
			}
			if n := t.aclOut.Load(); n != out {
				out = n
				log.Printf("usbvm: Bluetooth %s: data sent %d packets (%d bytes), received %d, completed events %d", busID, n, t.aclOutBytes.Load(), t.aclIn.Load(), t.completed.Load())
			}
		}
	}()
	return func() { close(stop) }
}

// SetBluetoothVM gives the adapters held to the Bluetooth VM,
// nil for the Bluetooth of the computer (ARCHITECTURE.md 11.6.5): their
// relays end and start again toward the new side.
func (m *Manager) SetBluetoothVM(driver BluetoothDriver) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.BluetoothVM = driver
	for busID, stop := range m.adapters {
		stop()
		delete(m.adapters, busID)
	}
	if m.connected {
		m.syncBluetooth()
	}
	m.tellAdapterLocked(true)
}
