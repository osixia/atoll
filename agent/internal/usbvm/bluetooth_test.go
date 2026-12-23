package usbvm

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"os"
	"slices"
	"testing"
	"time"

	usbvmv1 "github.com/osixia/atoll/agent/internal/usbvmproto/v1"
)

func TestReadH4(t *testing.T) {
	event := []byte{H4Event, 0x0e, 0x04, 0x01, 0x03, 0x0c, 0x00} // Command Complete of a Reset
	acl := append([]byte{H4ACL, 0x01, 0x20, 0x03, 0x00}, 1, 2, 3)
	iso := append([]byte{H4ISO, 0x01, 0x00, 0x02, 0x40}, 1, 2) // flags in the high bits of the length
	r := bufio.NewReader(bytes.NewReader(bytes.Join([][]byte{event, acl, iso}, nil)))
	for _, want := range [][]byte{event, acl, iso} {
		got, err := ReadH4(r, H4ACL, H4SCO, H4Event, H4ISO)
		if err != nil || !bytes.Equal(got, want) {
			t.Fatalf("got % x, %v; want % x", got, err, want)
		}
	}
	if _, err := ReadH4(r, H4Event); err != io.EOF {
		t.Fatalf("end: %v", err)
	}
	for name, stream := range map[string][]byte{
		"command from the VM": {H4Command, 0x03, 0x0c, 0x00},
		"vendor packet":       {0xff, 0x00},
		"truncated":           {H4Event, 0x0e, 0x04, 0x01},
		"truncated header":    {H4ACL, 0x01},
	} {
		if p, err := ReadH4(bufio.NewReader(bytes.NewReader(stream)), H4ACL, H4SCO, H4Event, H4ISO); err == nil {
			t.Errorf("%s: read % x", name, p)
		}
	}
}

func TestBluetoothAdapterStays(t *testing.T) {
	adapter := &usbvmv1.Device{BusId: "1-14", VendorId: 0x8087, ProductId: 0x0026,
		Interfaces: []*usbvmv1.Interface{{Class: 0xe0, Subclass: 1, Protocol: 1}, {Class: 0xe0, Subclass: 1, Protocol: 1}}}
	if !IsBluetoothAdapter(adapter) || IsBluetoothAdapter(key()) {
		t.Fatal("adapter not told from a key")
	}
	m := &Manager{Passes: allPass, Config: Config{Sockets: t.TempDir(), UID: os.Getuid()}}
	m.runs = func(pid int, domain string) bool { return pid == os.Getpid() }
	wait := fakeClock(m)
	m.set(true, []*usbvmv1.Device{adapter})
	defer m.detachAll()
	if err := m.Attach("1-14", "debian"); err == nil {
		t.Fatal("the Bluetooth adapter is given to an environment")
	}
	m.mu.Lock()
	held := m.adapters["1-14"] != nil
	m.mu.Unlock()
	if !held {
		t.Fatal("the adapter present at the start is not held for the host")
	}
	// Plugged in later, once the start settled, an adapter is not held.
	wait(bootCalm)
	later := &usbvmv1.Device{BusId: "1-3", Interfaces: adapter.Interfaces}
	m.set(true, []*usbvmv1.Device{adapter, later})
	m.mu.Lock()
	held = m.adapters["1-3"] != nil
	m.mu.Unlock()
	if held {
		t.Fatal("an adapter plugged in later is held")
	}
	// Unplugged, it is let go.
	m.set(true, nil)
	m.mu.Lock()
	held = len(m.adapters) > 0
	m.mu.Unlock()
	if held {
		t.Fatal("an unplugged adapter is still held")
	}
}

// The VM finds its devices one after the other while it starts: an adapter
// that comes before the inventory settles counts as present at the start;
// once it settled, or past its limit, as plugged in later.
func TestBluetoothAdapterOfTheStart(t *testing.T) {
	interfaces := []*usbvmv1.Interface{{Class: 0xe0, Subclass: 1, Protocol: 1}}
	adapter := &usbvmv1.Device{BusId: "1-10", VendorId: 0x8087, ProductId: 0x0033, Interfaces: interfaces}
	held := func(m *Manager, busID string) bool {
		m.mu.Lock()
		defer m.mu.Unlock()
		return m.adapters[busID] != nil
	}
	for _, c := range []struct {
		name  string
		steps []time.Duration
		want  bool
	}{
		{"a second after the first inventory", []time.Duration{time.Second}, true},
		{"after the inventory settled", []time.Duration{bootCalm}, false},
		{"while other devices keep coming, before the limit", []time.Duration{time.Second, time.Second, time.Second}, true},
		{"while other devices keep coming, past the limit", slices.Repeat([]time.Duration{1500 * time.Millisecond}, 11), false},
	} {
		m := &Manager{Passes: allPass, Config: Config{Sockets: t.TempDir(), UID: os.Getuid()}}
		m.runs = func(pid int, domain string) bool { return pid == os.Getpid() }
		wait := fakeClock(m)
		devices := []*usbvmv1.Device{key()}
		m.set(true, devices)
		// Other devices come, one at each step but the last, then the adapter.
		for i, step := range c.steps {
			wait(step)
			if i < len(c.steps)-1 {
				devices = append(devices, &usbvmv1.Device{BusId: fmt.Sprintf("2-%d", i+1), VendorId: 0x1234, ProductId: uint32(i + 1)})
			} else {
				devices = append(devices, adapter)
			}
			m.set(true, slices.Clone(devices))
		}
		if got := held(m, "1-10"); got != c.want {
			t.Errorf("%s: held %t, want %t", c.name, got, c.want)
		}
		m.detachAll()
	}
}

// fakeClock gives m a clock that only moves when the returned function asks.
func fakeClock(m *Manager) func(time.Duration) {
	now := time.Date(2026, 11, 9, 23, 24, 7, 0, time.UTC)
	m.now = func() time.Time { return now }
	return func(d time.Duration) { now = now.Add(d) }
}
