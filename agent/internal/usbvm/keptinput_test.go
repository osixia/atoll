package usbvm

import (
	"os"
	"path/filepath"
	"strconv"
	"testing"

	usbvmv1 "github.com/osixia/atoll/agent/internal/usbvmproto/v1"
	kinds "github.com/osixia/atoll/contracts/devices"
	"github.com/osixia/atoll/contracts/devices/devicestest"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
)

// fidoDescriptor is the report descriptor of the FIDO function of a
// security key: one application collection of CTAPHID, page 0xF1D0.
var fidoDescriptor = []byte{0x06, 0xd0, 0xf1, 0x09, 0x01, 0xa1, 0x01, 0x09, 0x20, 0x15, 0x00, 0x26, 0xff, 0x00, 0x75, 0x08, 0x95, 0x40, 0x81, 0x02, 0x09, 0x21, 0x91, 0x02, 0xc0}

// keptSysfs writes a device of the computer in a fake sysfs: its
// interfaces as class, authorized and bound, and a HID function with
// descriptor when given.
func keptSysfs(t *testing.T, root, name, class, serial string, interfaces ...keptInterface) {
	t.Helper()
	dir := filepath.Join(root, name)
	write := func(path, value string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(value+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write(filepath.Join(dir, "bDeviceClass"), class)
	write(filepath.Join(dir, "idVendor"), "046d")
	write(filepath.Join(dir, "idProduct"), "c31c")
	write(filepath.Join(dir, "product"), "Keyboard")
	write(filepath.Join(dir, "serial"), serial)
	var functions []kinds.Interface
	for n, i := range interfaces {
		class, err := strconv.ParseUint(i.class, 16, 8)
		if err != nil {
			t.Fatal(err)
		}
		functions = append(functions, kinds.Interface{Class: int(class), Subclass: n, Protocol: 1})
		sub := filepath.Join(dir, name+":1."+string(rune('0'+n)))
		write(filepath.Join(sub, "bInterfaceClass"), i.class)
		write(filepath.Join(sub, "bInterfaceSubClass"), "01")
		write(filepath.Join(sub, "bInterfaceProtocol"), "01")
		authorized := "0"
		if i.authorized {
			authorized = "1"
		}
		write(filepath.Join(sub, "authorized"), authorized)
		if i.bound {
			if err := os.Symlink("/sys/bus/usb/drivers/usbhid", filepath.Join(sub, "driver")); err != nil {
				t.Fatal(err)
			}
		}
		if i.descriptor != nil {
			path := filepath.Join(sub, "0003:046D:C31C.0001", "report_descriptor")
			write(path, "")
			if err := os.WriteFile(path, i.descriptor, 0o644); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := os.WriteFile(filepath.Join(dir, "descriptors"), devicestest.Descriptors(functions), 0o644); err != nil {
		t.Fatal(err)
	}
}

type keptInterface struct {
	class             string
	authorized, bound bool
	descriptor        []byte
}

func TestKeptInventory(t *testing.T) {
	root := t.TempDir()
	keptSysfs(t, root, "3-1", "00", "A", keptInterface{class: "03", authorized: true, bound: true})
	// A hub, a stick: no input, not listed.
	keptSysfs(t, root, "3-2", "09", "")
	keptSysfs(t, root, "3-3", "00", "S", keptInterface{class: "08"})
	// A security key, its keyboard and its FIDO function.
	keptSysfs(t, root, "3-4", "00", "K", keptInterface{class: "03", authorized: true, bound: true},
		keptInterface{class: "03", authorized: true, bound: true, descriptor: fidoDescriptor})
	// A keyboard with storage: listed with its storage, never driven.
	keptSysfs(t, root, "3-5", "00", "C", keptInterface{class: "03", authorized: true, bound: true}, keptInterface{class: "08"})
	devices, settled := keptInventory(root)
	if !settled {
		t.Fatal("not settled")
	}
	got := map[string]*usbvmv1.Device{}
	for _, d := range devices {
		got[d.BusId] = d
	}
	if len(got) != 3 || got["3-1"] == nil || got["3-4"] == nil || got["3-5"] == nil {
		t.Fatalf("devices %v", devices)
	}
	if got["3-1"].SecurityKey || !got["3-4"].SecurityKey || got["3-1"].Serial != "A" || got["3-1"].VendorId != 0x046d || len(got["3-5"].Interfaces) != 2 {
		t.Fatalf("devices %v", devices)
	}

	// An input function authorized whose driver is not bound yet: the
	// device waits, and the inventory is looked at again soon.
	keptSysfs(t, root, "3-6", "00", "L", keptInterface{class: "03", authorized: true, bound: true}, keptInterface{class: "03", authorized: true})
	devices, settled = keptInventory(root)
	if settled || len(devices) != 3 {
		t.Fatalf("settled %t, %d devices", settled, len(devices))
	}
}

func TestKeptDevice(t *testing.T) {
	for target, want := range map[string]string{
		"/sys/devices/pci0000:00/0000:00:14.0/usb3/3-2/3-2.1/3-2.1:1.0/0003:046D:C31C.0001/input/input7/event5": "3-2.1",
		"/sys/devices/virtual/input/input9/event7":                                                              "",
		"/sys/devices/platform/vhci_hcd.0/usb9/9-1/9-1:1.0/0003:17E9:0001.0002/input/input8/event6":             "",
		"/sys/devices/platform/i8042/serio0/input/input3/event3":                                                "",
	} {
		if got, ok := KeptDevice(target, ""); got != want || ok != (want != "") {
			t.Errorf("%s: %q %t, want %q", target, got, ok, want)
		}
	}
}

// The keyboards of the sockets the computer keeps follow the admission of
// those of the VM: retained at the start, admitted; a new one waits until
// accepted; a security key never types; the exception of the first
// keyboard is shared with the other side.
func TestKeptAdmission(t *testing.T) {
	const keyboard = usbvmv1.InputKind_INPUT_KIND_KEYBOARD
	const accepted, waiting, none = agentv1.InputState_INPUT_STATE_ACCEPTED, agentv1.InputState_INPUT_STATE_WAITING, agentv1.InputState_INPUT_STATE_UNSPECIFIED
	retained, unknown := usbKeyboard("3-1", "retained"), usbKeyboard("3-2", "new")
	key := usbKeyboard("3-3", "key")
	key.SecurityKey = true
	other := false
	m := &Manager{Passes: allPass, kept: true, BootAdmits: func(id string) bool { return id == identity(retained) },
		FirstKeyboard: func() bool { return true }, OtherKeyboard: func() bool { return other }}
	send := func(msg *usbvmv1.InputMessage) {
		t.Helper()
		if err := m.input(msg); err != nil {
			t.Fatal(err)
		}
	}
	wait := fakeClock(m)
	m.set(true, []*usbvmv1.Device{retained, key})
	send(announce(1, retained.BusId, keyboard))
	send(announce(3, key.BusId, keyboard))
	if !m.RetainedAtStart() {
		t.Fatal("retained keyboard not told to the other side")
	}
	wait(bootCalm)
	m.set(true, []*usbvmv1.Device{retained, key, unknown})
	send(announce(2, unknown.BusId, keyboard))
	if m.inputState(retained.BusId) != accepted || m.inputState(unknown.BusId) != waiting || m.inputState(key.BusId) != none {
		t.Fatalf("retained %v, new %v, key %v", m.inputState(retained.BusId), m.inputState(unknown.BusId), m.inputState(key.BusId))
	}
	if err := m.Accept(refOf(m, key.BusId)); err == nil {
		t.Fatal("security key accepted as a keyboard")
	}
	if err := m.Accept(refOf(m, unknown.BusId)); err != nil || m.inputState(unknown.BusId) != accepted {
		t.Fatalf("accept: %v, %v", err, m.inputState(unknown.BusId))
	}

	// Another keyboard elsewhere takes the exception away.
	other = true
	n := &Manager{Passes: allPass, kept: true, BootAdmits: func(string) bool { return false },
		FirstKeyboard: func() bool { return true }, OtherKeyboard: func() bool { return other }}
	n.set(true, []*usbvmv1.Device{unknown})
	if err := n.input(announce(2, unknown.BusId, keyboard)); err != nil {
		t.Fatal(err)
	}
	if n.inputState(unknown.BusId) != waiting {
		t.Fatalf("first keyboard admitted beside another: %v", n.inputState(unknown.BusId))
	}
}

func TestWithKept(t *testing.T) {
	kept := &agentv1.UsbVm{Connected: true, Devices: []*agentv1.UsbDevice{{BusId: "3-1", Input: agentv1.InputState_INPUT_STATE_WAITING}}}
	got := WithKept(&agentv1.UsbVm{Devices: []*agentv1.UsbDevice{{BusId: "1-1"}}}, kept)
	if !got.Connected || len(got.Devices) != 1 || got.Devices[0].BusId != KeptPrefix+"3-1" || kept.Devices[0].BusId != "3-1" {
		t.Fatalf("not connected VM: %v", got)
	}
	got = WithKept(&agentv1.UsbVm{Connected: true, Devices: []*agentv1.UsbDevice{{BusId: "1-1"}}}, kept)
	if len(got.Devices) != 2 || got.Devices[0].BusId != "1-1" {
		t.Fatalf("connected VM: %v", got)
	}
	if got := WithKept(nil, &agentv1.UsbVm{}); got != nil {
		t.Fatalf("nothing kept: %v", got)
	}
}
