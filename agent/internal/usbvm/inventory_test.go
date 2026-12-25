package usbvm

import (
	"bytes"
	"io"
	"strings"
	"testing"

	usbvmv1 "github.com/osixia/atoll/agent/internal/usbvmproto/v1"
	"github.com/osixia/atoll/contracts/frame"
)

func frames(t *testing.T, messages ...*usbvmv1.VmMessage) *bytes.Buffer {
	t.Helper()
	var b bytes.Buffer
	for _, m := range messages {
		if err := frame.Write(&b, m, MaxFrame); err != nil {
			t.Fatal(err)
		}
	}
	return &b
}

func hello(kernel string) *usbvmv1.VmMessage {
	return &usbvmv1.VmMessage{Body: &usbvmv1.VmMessage_Hello{Hello: &usbvmv1.Hello{Kernel: kernel}}}
}

func list(devices ...*usbvmv1.Device) *usbvmv1.VmMessage {
	return &usbvmv1.VmMessage{Body: &usbvmv1.VmMessage_Devices{Devices: &usbvmv1.Devices{Devices: devices}}}
}

func key() *usbvmv1.Device {
	return &usbvmv1.Device{BusId: "1-2", VendorId: 0x0781, ProductId: 0x5567, Product: "Cruzer Blade", Interfaces: []*usbvmv1.Interface{{Class: 8, Subclass: 6, Protocol: 0x50}}, SpeedKbps: 480000}
}

func TestRead(t *testing.T) {
	var kernel string
	var got [][]*usbvmv1.Device
	err := Read(frames(t, hello("7.0.0"), list(), list(key())),
		func(h *usbvmv1.Hello) { kernel = h.Kernel },
		func(d *usbvmv1.Devices) { got = append(got, d.Devices) }, nil)
	if err != io.EOF || kernel != "7.0.0" || len(got) != 2 || len(got[0]) != 0 || got[1][0].Product != "Cruzer Blade" {
		t.Fatalf("err %v, kernel %q, lists %v", err, kernel, got)
	}
}

func TestReadRefuses(t *testing.T) {
	long := key()
	long.Product = strings.Repeat("x", maxText+1)
	control := key()
	control.Serial = "a\x1bb"
	badBus := key()
	badBus.BusId = "../1"
	badClass := key()
	badClass.Interfaces = []*usbvmv1.Interface{{Class: 3, Protocol: 256}}
	duplicate := []*usbvmv1.Device{key(), key()}
	many := make([]*usbvmv1.Device, maxDevices+1)
	for i := range many {
		many[i] = key()
	}
	for name, stream := range map[string]*bytes.Buffer{
		"devices first":    frames(t, list(key())),
		"second hello":     frames(t, hello("a"), hello("b")),
		"long text":        frames(t, hello("a"), list(long)),
		"control":          frames(t, hello("a"), list(control)),
		"bus identifier":   frames(t, hello("a"), list(badBus)),
		"interface class":  frames(t, hello("a"), list(badClass)),
		"duplicate":        frames(t, hello("a"), list(duplicate...)),
		"too many":         frames(t, hello("a"), list(many...)),
		"control in hello": frames(t, hello("a\nb")),
		"memory":           frames(t, hello("a"), &usbvmv1.VmMessage{Body: &usbvmv1.VmMessage_Devices{Devices: &usbvmv1.Devices{AvailableKib: maxMemoryKiB + 1}}}),
	} {
		accepted := false
		err := Read(stream, func(*usbvmv1.Hello) {}, func(*usbvmv1.Devices) { accepted = true }, nil)
		if err == nil || err == io.EOF || accepted {
			t.Errorf("%s: err %v, accepted %v", name, err, accepted)
		}
	}
}

// Each change of what a device declares is told, for the rules to judge
// again those given to the islets; an inventory without change is not.
func TestListedTold(t *testing.T) {
	told := 0
	m := &Manager{Passes: allPass, Listed: func() { told++ }}
	stick := func(classes ...uint32) []*usbvmv1.Device {
		d := &usbvmv1.Device{BusId: "1-2", VendorId: 0x0781, ProductId: 0x5567, Number: 7}
		for _, c := range classes {
			d.Interfaces = append(d.Interfaces, &usbvmv1.Interface{Class: c})
		}
		return []*usbvmv1.Device{d}
	}
	for n, step := range []struct {
		devices []*usbvmv1.Device
		want    int
	}{{stick(8), 1}, {stick(8), 1}, {stick(8, 0xff), 2}} {
		if m.set(true, step.devices); told != step.want {
			t.Fatalf("step %d: told %d times, want %d", n, told, step.want)
		}
	}
}
