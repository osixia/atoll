package agentclient

import (
	"fmt"
	"slices"
	"testing"

	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
)

func TestIsletFailures(t *testing.T) {
	const a, b = "islet-00000001", "islet-00000002"
	c, ipc := clientFixture()
	stick := IsletUSBFailure{Islet: a, BusID: "1-2.3@00000000000000a1"}
	before := c.observe()
	ipc.response.NetworklessIslets = []string{b, "../x", b}
	ipc.response.IsletUsbFailures = []*agentv1.IsletUsbFailure{
		{Islet: a, BusId: "1-2.3@00000000000000a1"}, {Islet: a, BusId: "1-2.3@00000000000000a1"}, nil, {Islet: "x", BusId: "1-2@00000000000000a1"}, {Islet: a, BusId: "../1-2"}, {Islet: a, BusId: "1-2.4"},
		{Islet: a, BusId: "1-2.3@00000000000000a1\n"}, {Islet: a, BusId: "1-2.3@00000000000000a1", OfComputer: true}}
	if err := c.Refresh(t.Context()); err != nil {
		t.Fatal(err)
	}
	networkless, usb := c.IsletFailures()
	if !slices.Equal(networkless, []string{b}) || !slices.Equal(usb, []IsletUSBFailure{stick, {Islet: a, BusID: "1-2.3@00000000000000a1", OfComputer: true}}) {
		t.Fatal(networkless, usb)
	}
	told := c.observe()
	if notify, _ := before.changes(&told, false); !notify {
		t.Fatal("a failure not told")
	}
	given := told
	given.usbFailures = nil
	if notify, devices := told.changes(&given, false); !notify || devices {
		t.Fatal("the end of a failure not told alone")
	}
	networkless[0], usb[0].Islet = "changed", "changed"
	if n, u := c.IsletFailures(); n[0] != b || u[0] != stick {
		t.Fatal("a caller changed the client")
	}
	c.state.Available = false
	if n, u := c.IsletFailures(); n != nil || u != nil {
		t.Fatal("kept without the agent")
	}
	var many []string
	var devices []*agentv1.IsletUsbFailure
	for i := range 100 {
		many = append(many, fmt.Sprintf("islet-%08d", i))
		devices = append(devices, &agentv1.IsletUsbFailure{Islet: a, BusId: fmt.Sprintf("1-%d@00000000000000a1", i)})
	}
	if n, u := isletFailures(many, devices); len(n) != maxIsletAnswers || len(u) != maxIsletAnswers {
		t.Fatal("unbounded")
	}
}
