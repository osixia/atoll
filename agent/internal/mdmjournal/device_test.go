package mdmjournal

import (
	"maps"
	"strings"
	"testing"

	mdmreportv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/mdmreport/v1"
)

// A decision on a device is written as a line Select reads back: its bus,
// kind, serial number and decision for the MDM, the target and the reason
// on the computer alone.
func TestDeviceLine(t *testing.T) {
	d := DeviceDecision{Bus: "usb", Kind: "storage", Serial: "AB12CD34", Target: "travail", Decision: DeviceUsed, Reason: ReasonPerson}
	line := d.Line()
	if line != `device bus=usb kind=storage serial="AB12CD34" target="travail" decision=used reason=person` {
		t.Fatalf("%s", line)
	}
	r, _, ok := Select(entry(t, map[string]any{"MESSAGE": "2026/12/22 10:00:00 " + line}), exe)
	if !ok || r.Kind != "device" || !maps.Equal(r.Fields, map[string]string{"bus": "usb", "kind": "storage", "serial": "AB12CD34", "decision": "used"}) {
		t.Fatalf("%v %+v", ok, r)
	}
	e, ok := Event(r)
	if d := e.GetDevice(); !ok || d.Bus != mdmreportv1.DeviceBus_DEVICE_BUS_USB || d.Kind != mdmreportv1.DeviceKind_DEVICE_KIND_STORAGE ||
		d.Decision != mdmreportv1.Decision_DECISION_USED || d.Serial != "AB12CD34" || e.TimeUnix != 1800000000 {
		t.Fatalf("%v %v", ok, e)
	}

	r, _, ok = Select(entry(t, map[string]any{"MESSAGE": DeviceDecision{Bus: "bluetooth", Kind: "keyboard", Target: TargetComputer, Decision: DeviceRefused, Reason: ReasonRules}.Line()}), exe)
	if e, _ := Event(r); !ok || e.GetDevice().GetDecision() != mdmreportv1.Decision_DECISION_REFUSED || e.GetDevice().GetSerial() != "" {
		t.Fatalf("%v %+v", ok, r)
	}

	// A device taken back stays on the computer.
	line = DeviceDecision{Bus: "usb", Kind: "camera", Serial: "X1", Target: "travail", Decision: DeviceRemoved, Reason: ReasonLocked}.Line()
	if !strings.HasSuffix(line, " decision=removed reason=locked") {
		t.Fatal(line)
	}
	if r, _, ok := Select(entry(t, map[string]any{"MESSAGE": line}), exe); ok {
		t.Fatalf("kept %+v", r)
	}
}

// A serial number comes from the device: one that would break the line, or
// pass for another field, is left out, the decision kept. So are a target
// that is not an islet and the values out of their lists.
func TestDeviceLineTrapped(t *testing.T) {
	for _, s := range []string{
		`A1" decision=used target="internet`,
		"A1\ndevice bus=usb kind=storage decision=used",
		"A1 decision=used",
		"Contenu\x00",
		"Série-é",
		strings.Repeat("A", MaxSerial+1),
		`A1\`,
	} {
		line := DeviceDecision{Bus: "usb", Kind: "storage", Serial: s, Target: "Wifi Maison", Decision: DeviceRefused, Reason: "MotDePasse"}.Line()
		if strings.ContainsAny(line, "\n\x00") || strings.Count(line, "decision=") != 1 || strings.Contains(line, "target") {
			t.Fatalf("%q: %s", s, line)
		}
		r, _, ok := Select(entry(t, map[string]any{"MESSAGE": line}), exe)
		if !ok || r.Fields["decision"] != "refused" || r.Fields["serial"] != "" && r.Fields["serial"] != strings.TrimSpace(s) {
			t.Fatalf("%q: %v %+v", s, ok, r)
		}
		if strings.Contains(s, `\`) && r.Fields["serial"] != s {
			t.Fatalf("%q: %+v", s, r)
		}
		checkNever(t, r)
		if !strings.HasSuffix(line, " reason=unknown") {
			t.Fatal(line)
		}
	}
	line := DeviceDecision{Bus: "firewire", Kind: "Contenu", Decision: "maybe"}.Line()
	if line != "device bus=unknown kind=unknown decision=unknown reason=unknown" {
		t.Fatal(line)
	}
	if r, _, ok := Select(entry(t, map[string]any{"MESSAGE": line}), exe); ok {
		t.Fatalf("kept %+v", r)
	}
	// Written by hand, a line out of the patterns keeps nothing of them.
	r, _, ok := Select(entry(t, map[string]any{"MESSAGE": `device bus=usb kind=storage serial="Wifi Maison" decision=used reason=person`}), exe)
	if !ok || r.Fields["serial"] != "" {
		t.Fatalf("%v %+v", ok, r)
	}
	checkNever(t, r)
}
