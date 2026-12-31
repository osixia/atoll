package main

import (
	"bytes"
	"context"
	"log"
	"path/filepath"
	"strings"
	"testing"

	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
)

// auditLines gives the audit lines of the devices written while run runs.
func auditLines(t *testing.T, run func()) []string {
	t.Helper()
	var out bytes.Buffer
	writer, flags := log.Writer(), log.Flags()
	log.SetOutput(&out)
	log.SetFlags(0)
	defer func() { log.SetOutput(writer); log.SetFlags(flags) }()
	run()
	var lines []string
	for _, l := range strings.Split(out.String(), "\n") {
		if strings.HasPrefix(l, "device ") {
			lines = append(lines, l)
		}
	}
	return lines
}

// An attachment the rules refuse is written in the audit journal, once,
// with the kind, the serial number and the islet: the rules, or what the
// computer keeps.
func TestDeviceRulesAudit(t *testing.T) {
	s, err := openDeviceRules(testFiles(t, filepath.Join(t.TempDir(), "device-rules.pb")), func(id string) bool { return id == "debian" })
	if err != nil {
		t.Fatal(err)
	}
	storage := &agentv1.UsbDevice{BusId: "1-2", Serial: "A1\" decision=used", Interfaces: []*agentv1.UsbInterface{{Class: 0x08}}}
	network := &agentv1.UsbDevice{BusId: "1-4", Serial: "N1", Interfaces: []*agentv1.UsbInterface{{Class: 0x02}}}
	usb := &accessUSBFixture{state: &agentv1.UsbVm{Connected: true, Devices: []*agentv1.UsbDevice{storage, network}}}
	call := enforceDeviceRules(func(context.Context, *agentv1.Request) *agentv1.Response { return &agentv1.Response{} }, usb, s)
	ctx := context.Background()
	off := &agentv1.DeviceRules{Computer: &agentv1.DeviceRuleSet{Rules: []*agentv1.DeviceRule{{Bus: "usb", Kind: "storage"}}}}
	if r := call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_SET_DEVICE_RULES, DeviceRules: off}); r.Error != "" {
		t.Fatal(r.Error)
	}
	lines := auditLines(t, func() {
		for _, id := range []string{"1-2", "1-4"} {
			call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_USB_ATTACH, Id: id, Environment: "debian"})
		}
	})
	want := []string{
		`device bus=usb kind=storage target="debian" decision=refused reason=rules`,
		`device bus=usb kind=network serial="N1" target="debian" decision=refused reason=reserved`,
	}
	if strings.Join(lines, "\n") != strings.Join(want, "\n") {
		t.Fatalf("%q", lines)
	}
}
