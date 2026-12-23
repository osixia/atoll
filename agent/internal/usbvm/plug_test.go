package usbvm

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	usbvmv1 "github.com/osixia/atoll/agent/internal/usbvmproto/v1"
	"github.com/osixia/atoll/contracts/agentipc"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
)

// refOf is the reference of the device on busID, as the interface shows it.
func refOf(m *Manager, busID string) string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.ref(busID)
}

// givingManager gives the devices to debian, the test standing for its QEMU;
// gone are the references told unplugged.
func givingManager(t *testing.T) (m *Manager, gone *[]string, now *time.Time) {
	t.Helper()
	gone, now = &[]string{}, new(time.Time)
	*now = time.Unix(1000, 0)
	m = &Manager{Passes: allPass, Config: Config{Sockets: filepath.Join(t.TempDir(), "usb"), UID: os.Getuid()},
		runs: func(int, string) bool { return true }, now: func() time.Time { return *now },
		Gone: func(busID, mark string) { *gone = append(*gone, agentipc.USBRef(busID, mark)) }}
	return m, gone, now
}

func stick(number uint32, serial string) *usbvmv1.Device {
	d := key()
	d.Serial, d.Number = serial, number
	return d
}

// What the person chose on the screen is given, or nothing is: neither
// another device on the same socket, one that declares the same thing
// included, nor a device asked for without its mark.
func TestAttachOnlyTheDeviceShown(t *testing.T) {
	m, _, _ := givingManager(t)
	m.set(true, []*usbvmv1.Device{stick(1<<16|4, "")})
	shown := m.Agent().Devices[0].BusId
	for _, next := range []*usbvmv1.Device{stick(1<<16|5, "OTHER"), stick(1<<16|6, ""), stick(1<<16|7, "")} {
		m.set(true, []*usbvmv1.Device{next})
		for _, ref := range []string{shown, "1-2", "1-2@", "1-2@0000000000000000", "1-2@" + next.Serial} {
			if err := m.AttachToUID(ref, "debian", os.Getuid()); !errors.Is(err, ErrOther) {
				t.Fatalf("%s given for %q: %v", ref, next.Serial, err)
			}
		}
		if _, err := m.ReadFile(shown, "sda1/a.png", 10); !errors.Is(err, ErrOther) {
			t.Fatalf("read on another key: %v", err)
		}
		if _, err := m.NewWrite(shown, ""); !errors.Is(err, ErrOther) || m.CanWriteUpdate(shown) {
			t.Fatalf("written on another key: %v", err)
		}
		if err := m.Lend(shown, false); !errors.Is(err, ErrOther) {
			t.Fatalf("lent: %v", err)
		}
	}
	m.set(true, nil)
	if err := m.AttachToUID(shown, "debian", os.Getuid()); !errors.Is(err, ErrGone) {
		t.Fatalf("nothing plugged in: %v", err)
	}
	m.set(true, []*usbvmv1.Device{stick(1<<16|8, "")})
	if err := m.AttachToUID(m.Agent().Devices[0].BusId, "debian", os.Getuid()); err != nil {
		t.Fatal(err)
	}
}

// A device given leaves its islet when another takes its socket between two
// inventories; what was asked for the former does nothing to the next.
func TestGivenDeviceReplacedBetweenInventories(t *testing.T) {
	for name, next := range map[string]*usbvmv1.Device{"another": stick(1<<16|5, "OTHER"), "identical": stick(1<<16|5, "")} {
		t.Run(name, func(t *testing.T) {
			m, gone, _ := givingManager(t)
			m.set(true, []*usbvmv1.Device{stick(1<<16|4, "")})
			former := refOf(m, "1-2")
			if err := m.Attach("1-2", "debian"); err != nil {
				t.Fatal(err)
			}
			m.set(true, []*usbvmv1.Device{stick(1<<16|4, "")})
			if m.Holder(former) != "debian" || len(*gone) != 0 {
				t.Fatal("taken back while it stayed")
			}
			m.set(true, []*usbvmv1.Device{next})
			if m.Holder("1-2") != "" || !slices.Equal(*gone, []string{former}) {
				t.Fatalf("the islet has the next device: %q, gone %v", m.Holder("1-2"), *gone)
			}
			if err := m.Attach("1-2", "debian"); err != nil {
				t.Fatal(err)
			}
			m.Detach(former)
			if m.Holder(former) != "" || m.Holder("1-2") != "debian" {
				t.Fatal("the former device took the next one back")
			}
		})
	}
}

// The VM starts again: the same device stays given, another on its socket or
// none is not; until its return is told, its islet keeps it.
func TestGivenDeviceAcrossRestart(t *testing.T) {
	m, gone, now := givingManager(t)
	back := make(chan struct{}, 1)
	m.Back = func() { back <- struct{}{} }
	other := stick(1<<16|9, "B")
	other.BusId = "1-3"
	third := stick(1<<16|10, "C")
	third.BusId = "1-4"
	m.set(true, []*usbvmv1.Device{stick(1<<16|4, "A"), other, third})
	refs := []string{refOf(m, "1-2"), refOf(m, "1-3"), refOf(m, "1-4")}
	for _, bus := range []string{"1-2", "1-3", "1-4"} {
		if err := m.Attach(bus, "debian"); err != nil {
			t.Fatal(err)
		}
	}
	m.set(false, nil)
	_, mark := agentipc.CutUSBRef(refs[0])
	if m.Mark("1-2") != "" || !m.Away("1-2", mark) || len(*gone) != 0 {
		t.Fatal("unplugged by the stop of the VM")
	}
	if err := m.AttachToUID(refs[0], "debian", os.Getuid()); !errors.Is(err, ErrGone) {
		t.Fatalf("given without the VM: %v", err)
	}
	// Its first inventory, before it sees its devices.
	m.set(true, nil)
	swapped := stick(1<<16|3, "ELSE")
	swapped.BusId = "1-3"
	next := []*usbvmv1.Device{stick(1<<16|2, "A"), swapped}
	m.set(true, next)
	if m.Holder(refs[0]) != "debian" || refOf(m, "1-2") != refs[0] || m.Holder("1-3") != "" || m.Holder(refs[2]) != "debian" || !slices.Equal(*gone, refs[1:2]) {
		t.Fatalf("holders %q %q %q, gone %v", m.Holder(refs[0]), m.Holder("1-3"), m.Holder(refs[2]), *gone)
	}
	*now = now.Add(bootLimit)
	m.set(true, next)
	if m.Holder(refs[0]) != "debian" || m.Holder("1-4") != "" || !slices.Equal(*gone, refs[1:]) {
		t.Fatalf("one that did not come back stays: %v", *gone)
	}
	<-back
}

// A keyboard accepted, then another that declares the same thing: asked about.
func TestAcceptedKeyboardReplaced(t *testing.T) {
	m, _, now := givingManager(t)
	kbd := func(number uint32) *usbvmv1.Device {
		return &usbvmv1.Device{BusId: "1-5", VendorId: 1, ProductId: 2, Number: number, Interfaces: []*usbvmv1.Interface{{Class: 3, Subclass: 1, Protocol: 1}}}
	}
	m.set(true, nil)
	*now = now.Add(bootLimit)
	m.set(true, []*usbvmv1.Device{kbd(1)})
	m.mu.Lock()
	m.inputs = map[uint32]*inputDevice{1: {busID: "1-5", kind: usbvmv1.InputKind_INPUT_KIND_KEYBOARD}}
	m.mu.Unlock()
	state := func() agentv1.InputState { m.mu.Lock(); defer m.mu.Unlock(); return m.inputState("1-5") }
	shown := refOf(m, "1-5")
	if err := m.Accept(shown); err != nil || state() != agentv1.InputState_INPUT_STATE_ACCEPTED {
		t.Fatal(err, state())
	}
	m.set(true, []*usbvmv1.Device{kbd(2)})
	if state() != agentv1.InputState_INPUT_STATE_WAITING {
		t.Fatalf("the next keyboard is %v", state())
	}
	if err := m.Accept(shown); !errors.Is(err, ErrOther) {
		t.Fatalf("accepted for the former: %v", err)
	}
}

// The device changed between the check of a file request and its sending: the
// VM is not asked.
func TestAskOnlyTheDeviceShown(t *testing.T) {
	m, _, _ := givingManager(t)
	m.set(true, []*usbvmv1.Device{stick(1<<16|4, "")})
	shown := refOf(m, "1-2")
	m.set(true, []*usbvmv1.Device{stick(1<<16|5, "")})
	if err := m.ask(shown, &usbvmv1.HostRequest{Body: &usbvmv1.HostRequest_WriteFile{WriteFile: &usbvmv1.WriteFile{BusId: "1-2"}}}, &usbvmv1.FileWritten{}); !errors.Is(err, ErrOther) {
		t.Fatalf("asked for another key: %v", err)
	}
	if m.Holder(shown) != "" {
		t.Fatal("holder of a device gone")
	}
}
